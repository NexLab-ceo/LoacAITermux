import os
import sqlite3
import secrets
import hashlib
import hmac
from pathlib import Path
from typing import Optional

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response, Depends
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

load_dotenv()

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = DATA_DIR / "qwen_home.sqlite3"
STATIC_DIR = ROOT / "static"

SECRET = os.getenv("QWEN_HOME_SECRET", "")
OWNER_USERNAME = os.getenv("QWEN_HOME_OWNER_USERNAME", "owner")
OWNER_PASSWORD = os.getenv("QWEN_HOME_OWNER_PASSWORD", "")
MODEL_BASE = os.getenv("QWEN_API_BASE_URL", "http://127.0.0.1:8080/v1").rstrip("/")
MODEL_KEY = os.getenv("QWEN_API_KEY", "local")
MODEL_NAME = os.getenv("QWEN_MODEL", "Qwen2.5-Coder-3B")
SESSION_COOKIE = "qwen_home_session"

app = FastAPI(title="Qwen Home", version="0.1.0")


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return salt.hex() + ":" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split(":", 1)
        candidate = hash_password(password, bytes.fromhex(salt_hex)).split(":", 1)[1]
        return hmac.compare_digest(candidate, digest_hex)
    except (ValueError, TypeError):
        return False


def init_db():
    with db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('owner','member')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS chats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            title TEXT NOT NULL DEFAULT 'Новый чат',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id INTEGER NOT NULL REFERENCES chats(id),
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        count = conn.execute("SELECT COUNT(*) FROM users WHERE role='owner'").fetchone()[0]
        if count == 0:
            if not SECRET or len(SECRET) < 32:
                raise RuntimeError("Set QWEN_HOME_SECRET to a random value of at least 32 characters.")
            if not OWNER_PASSWORD or len(OWNER_PASSWORD) < 12:
                raise RuntimeError("Set QWEN_HOME_OWNER_PASSWORD to at least 12 characters.")
            conn.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(?,?, 'owner')",
                (OWNER_USERNAME, hash_password(OWNER_PASSWORD)),
            )


@app.on_event("startup")
def startup():
    init_db()


def current_user(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(401, "Требуется вход")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as conn:
        row = conn.execute(
            "SELECT id, username, role FROM users JOIN sessions ON users.id=sessions.user_id WHERE sessions.token_hash=?",
            (token_hash,),
        ).fetchone()
    if not row:
        raise HTTPException(401, "Сессия истекла")
    return dict(row)


class LoginBody(BaseModel):
    username: str
    password: str


class MemberBody(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9_-]+$")
    password: str = Field(min_length=12, max_length=256)


class ChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=20000)


@app.get("/api/health")
def health():
    return {"ok": True, "service": "Qwen Home", "model": MODEL_NAME}


@app.post("/api/login")
def login(body: LoginBody, response: Response):
    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
        if not user or not verify_password(body.password, user["password_hash"]):
            raise HTTPException(401, "Неверный логин или пароль")
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions(token_hash,user_id) VALUES(?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), user["id"]),
        )
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax", secure=os.getenv("COOKIE_SECURE", "false").lower() == "true", max_age=60*60*24*14)
    return {"username": user["username"], "role": user["role"]}


@app.post("/api/logout")
def logout(request: Request, response: Response, user=Depends(current_user)):
    token = request.cookies.get(SESSION_COOKIE, "")
    with db() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


@app.get("/api/me")
def me(user=Depends(current_user)):
    return user


@app.get("/api/chats")
def list_chats(user=Depends(current_user)):
    with db() as conn:
        rows = conn.execute(
            "SELECT id,title,created_at,updated_at FROM chats WHERE user_id=? ORDER BY updated_at DESC",
            (user["id"],),
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/chats")
def create_chat(user=Depends(current_user)):
    with db() as conn:
        cur = conn.execute("INSERT INTO chats(user_id) VALUES(?)", (user["id"],))
        chat_id = cur.lastrowid
    return {"id": chat_id, "title": "Новый чат"}


@app.get("/api/chats/{chat_id}/messages")
def get_messages(chat_id: int, user=Depends(current_user)):
    with db() as conn:
        chat = conn.execute("SELECT id FROM chats WHERE id=? AND user_id=?", (chat_id, user["id"])).fetchone()
        if not chat:
            raise HTTPException(404, "Чат не найден")
        rows = conn.execute(
            "SELECT role,content,created_at FROM messages WHERE chat_id=? ORDER BY id",
            (chat_id,),
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/chats/{chat_id}/messages")
async def send_message(chat_id: int, body: ChatBody, user=Depends(current_user)):
    with db() as conn:
        chat = conn.execute("SELECT id FROM chats WHERE id=? AND user_id=?", (chat_id, user["id"])).fetchone()
        if not chat:
            raise HTTPException(404, "Чат не найден")
        conn.execute("INSERT INTO messages(chat_id,role,content) VALUES(?,?,?)", (chat_id, "user", body.message))
        history = conn.execute(
            "SELECT role,content FROM messages WHERE chat_id=? ORDER BY id DESC LIMIT 20",
            (chat_id,),
        ).fetchall()
        history = list(reversed(history))
        conn.execute("UPDATE chats SET updated_at=CURRENT_TIMESTAMP WHERE id=?", (chat_id,))

    payload = {"model": MODEL_NAME, "messages": [
        {"role": "system", "content": "Ты Qwen Home — полезный семейный AI-ассистент. Помогай с программированием, объясняй решения и отвечай на русском, если пользователь пишет по-русски."},
        *[{"role": row["role"], "content": row["content"]} for row in history],
    ]}
    headers = {"Authorization": f"Bearer {MODEL_KEY}"}
    try:
        async with httpx.AsyncClient(timeout=180) as client:
            result = await client.post(f"{MODEL_BASE}/chat/completions", json=payload, headers=headers)
            result.raise_for_status()
            answer = result.json()["choices"][0]["message"]["content"]
    except Exception as exc:
        raise HTTPException(502, f"Не удалось обратиться к локальной Qwen: {type(exc).__name__}")
    with db() as conn:
        conn.execute("INSERT INTO messages(chat_id,role,content) VALUES(?,?,?)", (chat_id, "assistant", answer))
    return {"role": "assistant", "content": answer}


@app.post("/api/admin/users")
def create_member(body: MemberBody, user=Depends(current_user)):
    if user["role"] != "owner":
        raise HTTPException(403, "Только владелец может создавать аккаунты")
    with db() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(?,?,'member')",
                (body.username, hash_password(body.password)),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Такой логин уже существует")
    return {"id": cur.lastrowid, "username": body.username, "role": "member"}


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

@app.get("/")
def index():
    page = STATIC_DIR / "index.html"
    if not page.exists():
        return {"service": "Qwen Home", "docs": "/docs"}
    return FileResponse(page)
