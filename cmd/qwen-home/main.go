package main

import (
	"crypto/rand"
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
	"time"

	_ "modernc.org/sqlite"
	"golang.org/x/crypto/bcrypt"
)

type Server struct { db *sql.DB; modelURL, modelKey, modelName string }
type User struct { ID int64; Username, Role string }
type ctxKey string
const userKey ctxKey = "user"

func env(k, d string) string { if v:=os.Getenv(k); v!="" { return v }; return d }
func randomToken() (string,error) { b:=make([]byte,32); if _,e:=rand.Read(b); e!=nil{return "",e}; return hex.EncodeToString(b),nil }
func tokenHash(s string) string { h:=sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func jsonOut(w http.ResponseWriter, code int, v any) { w.Header().Set("Content-Type","application/json; charset=utf-8"); w.WriteHeader(code); _=json.NewEncoder(w).Encode(v) }
func fail(w http.ResponseWriter, code int, msg string) { jsonOut(w,code,map[string]string{"detail":msg}) }
func decode(r *http.Request,v any) error { return json.NewDecoder(http.MaxBytesReader(nil,r.Body,1<<20)).Decode(v) }

func main() {
	_ = os.MkdirAll("data",0700)
	db,err:=sql.Open("sqlite",filepath.Join("data","qwen_home.sqlite3")); if err!=nil {log.Fatal(err)}
	db.SetMaxOpenConns(1)
	s:=&Server{db:db,modelURL:strings.TrimRight(env("QWEN_API_BASE_URL","http://127.0.0.1:8080/v1"),"/"),modelKey:env("QWEN_API_KEY","local"),modelName:env("QWEN_MODEL","Qwen2.5-Coder-3B")}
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
	CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY,chat_id INTEGER NOT NULL REFERENCES chats(id),role TEXT NOT NULL,content TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);`)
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
func (s *Server) createUser(w http.ResponseWriter,r *http.Request){if current(r).Role!="owner"{fail(w,403,"Только владелец может создавать аккаунты");return};var b struct{Username string `json:"username"`;Password string `json:"password"`};if decode(r,&b)!=nil||len(b.Username)<3||len(b.Username)>32||len(b.Password)<12{fail(w,400,"Логин: 3–32 символа; пароль: минимум 12 символов");return};hash,e:=bcrypt.GenerateFromPassword([]byte(b.Password),bcrypt.DefaultCost);if e!=nil{fail(w,500,"Ошибка пароля");return};res,e:=s.db.Exec("INSERT INTO users(username,password_hash,role) VALUES(?,?,'member')",b.Username,string(hash));if e!=nil{fail(w,409,"Не удалось создать аккаунт: проверь логин");return};id,_:=res.LastInsertId();jsonOut(w,200,map[string]any{"id":id,"username":b.Username,"role":"member"})}
func securityHeaders(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("X-Content-Type-Options","nosniff");w.Header().Set("Referrer-Policy","same-origin");next.ServeHTTP(w,r)})}
