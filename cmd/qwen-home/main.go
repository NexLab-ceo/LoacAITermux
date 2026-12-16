package main

import (
	"crypto/rand"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"crypto/sha256"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"io"
	"net/url"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
	"golang.org/x/crypto/bcrypt"
)

type Server struct { db *sql.DB; modelURL, modelKey, modelName string; gate *PriorityGate }
type PriorityGate struct { mu sync.Mutex; cond *sync.Cond; busy bool; owners, members int }
func NewPriorityGate()*PriorityGate { g:=&PriorityGate{}; g.cond=sync.NewCond(&g.mu); return g }
func (g *PriorityGate) Acquire(role string) { g.mu.Lock(); if role=="owner" {g.owners++} else {g.members++}; for g.busy || (role!="owner" && g.owners>0) {g.cond.Wait()}; if role=="owner" {g.owners--} else {g.members--}; g.busy=true; g.mu.Unlock() }
func (g *PriorityGate) Release() {g.mu.Lock();g.busy=false;g.cond.Broadcast();g.mu.Unlock()}
type User struct { ID int64; Username, Role string }
type ctxKey string
const userKey ctxKey = "user"

func env(k, d string) string { if v:=os.Getenv(k); v!="" { return v }; return d }
func randomToken() (string,error) { b:=make([]byte,32); if _,e:=rand.Read(b); e!=nil{return "",e}; return hex.EncodeToString(b),nil }
func tokenHash(s string) string { h:=sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func jsonOut(w http.ResponseWriter, code int, v any) { w.Header().Set("Content-Type","application/json; charset=utf-8"); w.WriteHeader(code); _=json.NewEncoder(w).Encode(v) }
func fail(w http.ResponseWriter, code int, msg string) { jsonOut(w,code,map[string]string{"detail":msg}) }
func decode(r *http.Request,v any) error { return json.NewDecoder(io.LimitReader(r.Body,1<<20)).Decode(v) }

func main() {
	_ = os.MkdirAll("data",0700)
	db,err:=sql.Open("sqlite",filepath.Join("data","qwen_home.sqlite3")); if err!=nil {log.Fatal(err)}
	db.SetMaxOpenConns(1)
	s:=&Server{db:db,gate:NewPriorityGate(),modelURL:strings.TrimRight(env("QWEN_API_BASE_URL","http://127.0.0.1:8080/v1"),"/"),modelKey:env("QWEN_API_KEY","local"),modelName:env("QWEN_MODEL","Qwen2.5-Coder-3B")}
	if err=s.init(); err!=nil {log.Fatal(err)}
	mux:=http.NewServeMux()
	mux.HandleFunc("GET /api/health",s.health)
	mux.HandleFunc("POST /api/login",s.login)
	mux.Handle("POST /api/logout",s.auth(http.HandlerFunc(s.logout)))
	mux.Handle("GET /api/me",s.auth(http.HandlerFunc(s.me)))
	mux.Handle("GET /api/chats",s.auth(http.HandlerFunc(s.chats)))
	mux.Handle("POST /api/chats",s.auth(http.HandlerFunc(s.newChat)))
	mux.Handle("GET /api/chats/{id}/messages",s.auth(http.HandlerFunc(s.messages)))
	mux.Handle("POST /api/chats/{id}/messages",s.auth(http.HandlerFunc(s.sendMessage)))
	mux.Handle("POST /api/admin/users",s.auth(http.HandlerFunc(s.createUser)))
	mux.Handle("GET /api/search",s.auth(http.HandlerFunc(s.search)))
	mux.Handle("GET /api/github/connect",s.auth(http.HandlerFunc(s.githubConnect)))
	mux.Handle("GET /api/github/callback",s.auth(http.HandlerFunc(s.githubCallback)))
	mux.Handle("GET /api/github/status",s.auth(http.HandlerFunc(s.githubStatus)))
	mux.Handle("GET /api/github/repos",s.auth(http.HandlerFunc(s.githubRepos)))
	mux.Handle("GET /api/github/contents",s.auth(http.HandlerFunc(s.githubContents)))
	mux.Handle("/",http.FileServer(http.Dir("static")))
	addr:=env("QWEN_HOME_ADDR",":8787")
	log.Printf("Qwen Home listening on %s",addr)
	log.Fatal(http.ListenAndServe(addr,securityHeaders(mux)))
}
func (s *Server) init() error {
	_,e:=s.db.Exec(`PRAGMA foreign_keys=ON;
	CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('owner','member')),created_at TEXT DEFAULT CURRENT_TIMESTAMP);
	CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),created_at TEXT DEFAULT CURRENT_TIMESTAMP);
	CREATE TABLE IF NOT EXISTS chats(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),title TEXT NOT NULL DEFAULT 'Новый чат',created_at TEXT DEFAULT CURRENT_TIMESTAMP,updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
	CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY,chat_id INTEGER NOT NULL REFERENCES chats(id),role TEXT NOT NULL,content TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
	CREATE TABLE IF NOT EXISTS github_connections(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,login TEXT NOT NULL,token_enc TEXT NOT NULL,connected_at TEXT DEFAULT CURRENT_TIMESTAMP);`)
	if e!=nil{return e}
	var n int; if e=s.db.QueryRow("SELECT COUNT(*) FROM users WHERE role='owner'").Scan(&n);e!=nil{return e}
	if n==0 {
		secret:=env("QWEN_HOME_SECRET",""); password:=env("QWEN_HOME_OWNER_PASSWORD","")
		if len(secret)<32 || len(password)<12 {return errors.New("set QWEN_HOME_SECRET (32+ chars) and QWEN_HOME_OWNER_PASSWORD (12+ chars) before first start")}
		hash,e:=bcrypt.GenerateFromPassword([]byte(password),bcrypt.DefaultCost);if e!=nil{return e}
		_,e=s.db.Exec("INSERT INTO users(username,password_hash,role) VALUES(?,?, 'owner')",env("QWEN_HOME_OWNER_USERNAME","owner"),string(hash));return e
	}
	return nil
}
func (s *Server) auth(next http.Handler) http.Handler { return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
	c,e:=r.Cookie("qwen_home_session");if e!=nil{fail(w,401,"Требуется вход");return}
	var u User;e=s.db.QueryRow("SELECT users.id,users.username,users.role FROM users JOIN sessions ON users.id=sessions.user_id WHERE sessions.token_hash=?",tokenHash(c.Value)).Scan(&u.ID,&u.Username,&u.Role)
	if e!=nil{fail(w,401,"Сессия истекла");return}; next.ServeHTTP(w,r.WithContext(withUser(r,u)))
})}
func withUser(r *http.Request,u User) *http.Request { return r.WithContext(contextWith(r,u)) }
func contextWith(r *http.Request,u User) context.Context { return context.WithValue(r.Context(),userKey,u) }
func current(r *http.Request) User { return r.Context().Value(userKey).(User) }
func (s *Server) health(w http.ResponseWriter,r *http.Request){jsonOut(w,200,map[string]any{"ok":true,"service":"Qwen Home","model":s.modelName})}
func (s *Server) login(w http.ResponseWriter,r *http.Request){
	var b struct{Username string `json:"username"`;Password string `json:"password"`};if decode(r,&b)!=nil{fail(w,400,"Некорректный запрос");return}
	var id int64;var hash,role string;e:=s.db.QueryRow("SELECT id,password_hash,role FROM users WHERE username=?",b.Username).Scan(&id,&hash,&role)
	if e!=nil || bcrypt.CompareHashAndPassword([]byte(hash),[]byte(b.Password))!=nil{fail(w,401,"Неверный логин или пароль");return}
	t,e:=randomToken();if e!=nil{fail(w,500,"Не удалось создать сессию");return}
	_,e=s.db.Exec("INSERT INTO sessions(token_hash,user_id) VALUES(?,?)",tokenHash(t),id);if e!=nil{fail(w,500,"Ошибка сессии");return}
	http.SetCookie(w,&http.Cookie{Name:"qwen_home_session",Value:t,Path:"/",HttpOnly:true,SameSite:http.SameSiteLaxMode,Secure:strings.EqualFold(env("COOKIE_SECURE","false"),"true"),MaxAge:1209600})
	jsonOut(w,200,map[string]string{"username":b.Username,"role":role})
}
func (s *Server) logout(w http.ResponseWriter,r *http.Request){c,_:=r.Cookie("qwen_home_session");if c!=nil{_,_=s.db.Exec("DELETE FROM sessions WHERE token_hash=?",tokenHash(c.Value))};http.SetCookie(w,&http.Cookie{Name:"qwen_home_session",Value:"",Path:"/",MaxAge:-1,HttpOnly:true});jsonOut(w,200,map[string]bool{"ok":true})}
func (s *Server) me(w http.ResponseWriter,r *http.Request){u:=current(r);jsonOut(w,200,map[string]any{"id":u.ID,"username":u.Username,"role":u.Role})}
func (s *Server) chats(w http.ResponseWriter,r *http.Request){rows,e:=s.db.Query("SELECT id,title,created_at,updated_at FROM chats WHERE user_id=? ORDER BY updated_at DESC",current(r).ID);if e!=nil{fail(w,500,"Ошибка БД");return};defer rows.Close();out:=[]map[string]any{};for rows.Next(){var id int64;var title,created,updated string;_ = rows.Scan(&id,&title,&created,&updated);out=append(out,map[string]any{"id":id,"title":title,"created_at":created,"updated_at":updated})};jsonOut(w,200,out)}
func (s *Server) newChat(w http.ResponseWriter,r *http.Request){res,e:=s.db.Exec("INSERT INTO chats(user_id) VALUES(?)",current(r).ID);if e!=nil{fail(w,500,"Ошибка БД");return};id,_:=res.LastInsertId();jsonOut(w,200,map[string]any{"id":id,"title":"Новый чат"})}
func (s *Server) ownedChat(r *http.Request)(int64,bool){var id int64;_,e:=fmt.Sscan(r.PathValue("id"),&id);if e!=nil{return 0,false};var found int; e=s.db.QueryRow("SELECT COUNT(*) FROM chats WHERE id=? AND user_id=?",id,current(r).ID).Scan(&found);return id,e==nil&&found==1}
func (s *Server) messages(w http.ResponseWriter,r *http.Request){id,ok:=s.ownedChat(r);if !ok{fail(w,404,"Чат не найден");return};rows,e:=s.db.Query("SELECT role,content,created_at FROM messages WHERE chat_id=? ORDER BY id",id);if e!=nil{fail(w,500,"Ошибка БД");return};defer rows.Close();out:=[]map[string]string{};for rows.Next(){var role,content,created string;_=rows.Scan(&role,&content,&created);out=append(out,map[string]string{"role":role,"content":content,"created_at":created})};jsonOut(w,200,out)}
func (s *Server) sendMessage(w http.ResponseWriter,r *http.Request){id,ok:=s.ownedChat(r);if !ok{fail(w,404,"Чат не найден");return};var b struct{Message string `json:"message"`};if decode(r,&b)!=nil||strings.TrimSpace(b.Message)==""||len(b.Message)>20000{fail(w,400,"Сообщение пустое или слишком длинное");return}
	_,e:=s.db.Exec("INSERT INTO messages(chat_id,role,content) VALUES(?,'user',?)",id,b.Message);if e!=nil{fail(w,500,"Ошибка сохранения");return}
	rows,e:=s.db.Query("SELECT role,content FROM messages WHERE chat_id=? ORDER BY id DESC LIMIT 20",id);if e!=nil{fail(w,500,"Ошибка истории");return};type msg struct{Role string `json:"role"`;Content string `json:"content"`};hist:=[]msg{};for rows.Next(){var m msg;_=rows.Scan(&m.Role,&m.Content);hist=append(hist,m)};rows.Close()
	systemPrompt:="Ты Qwen Home, семейный AI-ассистент. Помогай с программированием и отвечай на русском, если пользователь пишет по-русски."
	if strings.HasPrefix(strings.TrimSpace(b.Message),"/search ") {
		query:=strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(b.Message),"/search "))
		results,searchErr:=s.searchResults(r,query)
		if searchErr!=nil { systemPrompt+=" Поиск в интернете завершился ошибкой: "+searchErr.Error() } else { systemPrompt+="\n\nРезультаты веб-поиска (используй их как источники, не выдумывай факты):\n"+string(results) }
	}
	messages:=[]msg{{Role:"system",Content:systemPrompt}};for i:=len(hist)-1;i>=0;i--{messages=append(messages,hist[i])}
	payload:=map[string]any{"model":s.modelName,"messages":messages};raw,_:=json.Marshal(payload)
	// Owner requests are scheduled ahead of waiting family requests.
	s.gate.Acquire(current(r).Role); defer s.gate.Release()
	req,_:=http.NewRequest("POST",s.modelURL+"/chat/completions",strings.NewReader(string(raw)));req.Header.Set("Content-Type","application/json");req.Header.Set("Authorization","Bearer "+s.modelKey)
	client:=http.Client{Timeout:180*time.Second};resp,e:=client.Do(req);if e!=nil{fail(w,502,"Не удалось подключиться к локальной Qwen");return};defer resp.Body.Close();var result struct{Choices []struct{Message msg `json:"message"`} `json:"choices"`};if resp.StatusCode<200||resp.StatusCode>=300||json.NewDecoder(resp.Body).Decode(&result)!=nil||len(result.Choices)==0{fail(w,502,"Локальная модель вернула ошибку");return}
	answer:=result.Choices[0].Message.Content;_,e=s.db.Exec("INSERT INTO messages(chat_id,role,content) VALUES(?,'assistant',?)",id,answer);if e!=nil{fail(w,500,"Ошибка сохранения ответа");return};_,_=s.db.Exec("UPDATE chats SET updated_at=CURRENT_TIMESTAMP WHERE id=?",id);jsonOut(w,200,map[string]string{"role":"assistant","content":answer})
}
func (s *Server) searchResults(r *http.Request,q string)([]byte,error) {
	if q==""||len(q)>300{return nil,fmt.Errorf("запрос пустой или слишком длинный")}
	key:=os.Getenv("BRAVE_SEARCH_API_KEY");if key==""{return nil,fmt.Errorf("не настроен BRAVE_SEARCH_API_KEY")}
	target:="https://api.search.brave.com/res/v1/web/search?q="+url.QueryEscape(q)
	req,err:=http.NewRequestWithContext(r.Context(),"GET",target,nil);if err!=nil{return nil,err}
	req.Header.Set("Accept","application/json");req.Header.Set("X-Subscription-Token",key)
	client:=http.Client{Timeout:15*time.Second};resp,err:=client.Do(req);if err!=nil{return nil,err};defer resp.Body.Close()
	if resp.StatusCode<200||resp.StatusCode>=300{return nil,fmt.Errorf("поиск вернул HTTP %d",resp.StatusCode)}
	return io.ReadAll(io.LimitReader(resp.Body,1<<20))
}
func (s *Server) search(w http.ResponseWriter,r *http.Request) {
	data,err:=s.searchResults(r,strings.TrimSpace(r.URL.Query().Get("q")))
	if err!=nil{fail(w,503,err.Error());return}
	w.Header().Set("Content-Type","application/json; charset=utf-8");_,_=w.Write(data)
}

func (s *Server) ownerOnly(w http.ResponseWriter,r *http.Request) bool {
	if current(r).Role!="owner" { fail(w,403,"Подключать GitHub может только владелец"); return false }; return true
}
func (s *Server) githubSecret() []byte {
	secret:=os.Getenv("QWEN_HOME_SECRET"); h:=sha256.Sum256([]byte(secret)); return h[:]
}
func (s *Server) sealToken(token string)(string,error) {
	block,e:=aes.NewCipher(s.githubSecret()); if e!=nil{return "",e}; g,e:=cipher.NewGCM(block);if e!=nil{return "",e}
	nonce:=make([]byte,g.NonceSize());if _,e=rand.Read(nonce);e!=nil{return "",e}
	out:=g.Seal(nonce,nonce,[]byte(token),nil);return base64.RawURLEncoding.EncodeToString(out),nil
}
func (s *Server) openToken(value string)(string,error) {
	raw,e:=base64.RawURLEncoding.DecodeString(value);if e!=nil{return "",e};block,e:=aes.NewCipher(s.githubSecret());if e!=nil{return "",e};g,e:=cipher.NewGCM(block);if e!=nil{return "",e}
	if len(raw)<g.NonceSize(){return "",errors.New("invalid encrypted token")};plain,e:=g.Open(nil,raw[:g.NonceSize()],raw[g.NonceSize():],nil);return string(plain),e
}
func (s *Server) githubConnect(w http.ResponseWriter,r *http.Request) {
	if !s.ownerOnly(w,r){return}
	id,secret:=os.Getenv("GITHUB_CLIENT_ID"),os.Getenv("GITHUB_CLIENT_SECRET")
	if id==""||secret==""{fail(w,503,"Задай GITHUB_CLIENT_ID и GITHUB_CLIENT_SECRET");return}
	state,e:=randomToken();if e!=nil{fail(w,500,"Не удалось создать OAuth state");return}
	http.SetCookie(w,&http.Cookie{Name:"qwen_github_state",Value:state,Path:"/api/github/callback",HttpOnly:true,SameSite:http.SameSiteLaxMode,Secure:strings.EqualFold(env("COOKIE_SECURE","false"),"true"),MaxAge:600})
	callback:=env("GITHUB_CALLBACK_URL","")
	if callback==""{fail(w,503,"Задай GITHUB_CALLBACK_URL");return}
	u:="https://github.com/login/oauth/authorize?client_id="+url.QueryEscape(id)+"&redirect_uri="+url.QueryEscape(callback)+"&scope="+url.QueryEscape("read:user repo")+"&state="+url.QueryEscape(state)
	http.Redirect(w,r,u,http.StatusFound)
}
func (s *Server) githubCallback(w http.ResponseWriter,r *http.Request) {
	if !s.ownerOnly(w,r){return}
	stateCookie,e:=r.Cookie("qwen_github_state");if e!=nil||stateCookie.Value==""||stateCookie.Value!=r.URL.Query().Get("state"){fail(w,400,"OAuth state не совпадает; попробуй подключить GitHub заново");return}
	http.SetCookie(w,&http.Cookie{Name:"qwen_github_state",Value:"",Path:"/api/github/callback",MaxAge:-1,HttpOnly:true})
	if r.URL.Query().Get("error")!=""{http.Redirect(w,r,"/?github=denied",http.StatusSeeOther);return}
	code:=r.URL.Query().Get("code");if code==""{fail(w,400,"GitHub не вернул authorization code");return}
	body,_:=json.Marshal(map[string]string{"client_id":os.Getenv("GITHUB_CLIENT_ID"),"client_secret":os.Getenv("GITHUB_CLIENT_SECRET"),"code":code,"redirect_uri":os.Getenv("GITHUB_CALLBACK_URL")})
	req,e:=http.NewRequestWithContext(r.Context(),"POST","https://github.com/login/oauth/access_token",strings.NewReader(string(body)));if e!=nil{fail(w,500,"OAuth request error");return}
	req.Header.Set("Accept","application/json");req.Header.Set("Content-Type","application/json")
	client:=http.Client{Timeout:20*time.Second};resp,e:=client.Do(req);if e!=nil{fail(w,502,"Не удалось обменять OAuth code");return};defer resp.Body.Close()
	var tokenResp struct{AccessToken string `json:"access_token"`;Error string `json:"error"`};if json.NewDecoder(resp.Body).Decode(&tokenResp)!=nil||tokenResp.AccessToken==""{fail(w,502,"GitHub не выдал access token: "+tokenResp.Error);return}
	profileReq,_:=http.NewRequestWithContext(r.Context(),"GET","https://api.github.com/user",nil);profileReq.Header.Set("Authorization","Bearer "+tokenResp.AccessToken);profileReq.Header.Set("Accept","application/vnd.github+json");profileReq.Header.Set("X-GitHub-Api-Version","2022-11-28")
	profileResp,e:=client.Do(profileReq);if e!=nil{fail(w,502,"Не удалось получить профиль GitHub");return};defer profileResp.Body.Close()
	var profile struct{Login string `json:"login"`};if profileResp.StatusCode!=200||json.NewDecoder(profileResp.Body).Decode(&profile)!=nil||profile.Login==""{fail(w,502,"GitHub профиль недоступен");return}
	enc,e:=s.sealToken(tokenResp.AccessToken);if e!=nil{fail(w,500,"Не удалось защитить токен");return}
	_,e=s.db.Exec("INSERT INTO github_connections(user_id,login,token_enc) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET login=excluded.login,token_enc=excluded.token_enc,connected_at=CURRENT_TIMESTAMP",current(r).ID,profile.Login,enc)
	if e!=nil{fail(w,500,"Не удалось сохранить подключение");return}
	http.Redirect(w,r,"/?github=connected",http.StatusSeeOther)
}
func (s *Server) githubAccess(r *http.Request)(string,error) {
	var enc string;e:=s.db.QueryRow("SELECT token_enc FROM github_connections WHERE user_id=? AND ?='owner'",current(r).ID,current(r).Role).Scan(&enc);if e!=nil{return "",e};return s.openToken(enc)
}
func (s *Server) githubStatus(w http.ResponseWriter,r *http.Request) {
	if !s.ownerOnly(w,r){return};var login string;e:=s.db.QueryRow("SELECT login FROM github_connections WHERE user_id=?",current(r).ID).Scan(&login)
	if e==sql.ErrNoRows{jsonOut(w,200,map[string]any{"connected":false});return};if e!=nil{fail(w,500,"Ошибка базы");return};jsonOut(w,200,map[string]any{"connected":true,"login":login})
}
func (s *Server) githubRepos(w http.ResponseWriter,r *http.Request) {
	if !s.ownerOnly(w,r){return};token,e:=s.githubAccess(r);if e!=nil{fail(w,404,"GitHub не подключён");return}
	page:=r.URL.Query().Get("page");if page==""{page="1"}
	req,e:=http.NewRequestWithContext(r.Context(),"GET","https://api.github.com/user/repos?sort=updated&per_page=50&page="+url.QueryEscape(page),nil);if e!=nil{fail(w,500,"Ошибка запроса");return}
	req.Header.Set("Authorization","Bearer "+token);req.Header.Set("Accept","application/vnd.github+json");req.Header.Set("X-GitHub-Api-Version","2022-11-28")
	resp,e:=(&http.Client{Timeout:20*time.Second}).Do(req);if e!=nil{fail(w,502,"GitHub API недоступен");return};defer resp.Body.Close()
	if resp.StatusCode!=200{fail(w,502,"GitHub API вернул HTTP "+resp.Status);return}
	var repos []struct{FullName string `json:"full_name"`;Private bool `json:"private"`;HTMLURL string `json:"html_url"`;Description string `json:"description"`;DefaultBranch string `json:"default_branch"`}
	if json.NewDecoder(io.LimitReader(resp.Body,2<<20)).Decode(&repos)!=nil{fail(w,502,"Не удалось прочитать список репозиториев");return};jsonOut(w,200,repos)
}
func (s *Server) githubContents(w http.ResponseWriter,r *http.Request) {
	if !s.ownerOnly(w,r){return};token,e:=s.githubAccess(r);if e!=nil{fail(w,404,"GitHub не подключён");return}
	repo:=strings.TrimSpace(r.URL.Query().Get("repo"));path:=strings.Trim(strings.TrimSpace(r.URL.Query().Get("path")),"/")
	parts:=strings.Split(repo,"/");if len(parts)!=2||parts[0]==""||parts[1]==""{fail(w,400,"Укажи repo в формате owner/name");return}
	target:="https://api.github.com/repos/"+url.PathEscape(parts[0])+"/"+url.PathEscape(parts[1])+"/contents"
	if path!=""{for _,part:=range strings.Split(path,"/"){target+="/"+url.PathEscape(part)}}
	if ref:=r.URL.Query().Get("ref");ref!=""{target+="?ref="+url.QueryEscape(ref)}
	req,e:=http.NewRequestWithContext(r.Context(),"GET",target,nil);if e!=nil{fail(w,500,"Ошибка запроса");return};req.Header.Set("Authorization","Bearer "+token);req.Header.Set("Accept","application/vnd.github+json");req.Header.Set("X-GitHub-Api-Version","2022-11-28")
	resp,e:=(&http.Client{Timeout:20*time.Second}).Do(req);if e!=nil{fail(w,502,"GitHub API недоступен");return};defer resp.Body.Close();w.Header().Set("Content-Type","application/json; charset=utf-8");w.WriteHeader(resp.StatusCode);_,_=io.Copy(w,io.LimitReader(resp.Body,2<<20))
}

func (s *Server) createUser(w http.ResponseWriter,r *http.Request){if current(r).Role!="owner"{fail(w,403,"Только владелец может создавать аккаунты");return};var b struct{Username string `json:"username"`;Password string `json:"password"`};if decode(r,&b)!=nil||len(b.Username)<3||len(b.Username)>32||len(b.Password)<12{fail(w,400,"Логин: 3–32 символа; пароль: минимум 12 символов");return};hash,e:=bcrypt.GenerateFromPassword([]byte(b.Password),bcrypt.DefaultCost);if e!=nil{fail(w,500,"Ошибка пароля");return};res,e:=s.db.Exec("INSERT INTO users(username,password_hash,role) VALUES(?,?,'member')",b.Username,string(hash));if e!=nil{fail(w,409,"Не удалось создать аккаунт: проверь логин");return};id,_:=res.LastInsertId();jsonOut(w,200,map[string]any{"id":id,"username":b.Username,"role":"member"})}
func securityHeaders(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("X-Content-Type-Options","nosniff");w.Header().Set("Referrer-Policy","same-origin");next.ServeHTTP(w,r)})}
