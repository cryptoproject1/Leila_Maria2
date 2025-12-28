from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
from pathlib import Path
import secrets
from typing import Any, Dict, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from .database import SessionLocal, init_db
from .models import RSAChallenge, User
from .rsa_utils import rsa_oaep_encrypt_b64
from .security import create_access_token, decode_token, hash_password, verify_password


load_dotenv()  # load backend/.env if present

app = FastAPI(title="SecureChat")

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT / "frontend"
STATIC_DIR = FRONTEND_DIR / "static"

# Serve frontend (no separate dev server required)
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
if (FRONTEND_DIR / "app").exists():
    app.mount("/app", StaticFiles(directory=str(FRONTEND_DIR / "app")), name="app")

if (FRONTEND_DIR / "env.js").exists():
    @app.get("/env.js")
    def env_js():
        return FileResponse(str(FRONTEND_DIR / "env.js"))

# CORS: allow common local dev origins and optional extra origins from env.
extra = [o.strip() for o in os.environ.get("SECURECHAT_CORS_ORIGINS", "").split(",") if o.strip()]
allow_origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://192.168.1.105:3000","http://192.168.1.105:8000",
    "null",  # allow opening html directly in browser (file://)
] + extra

app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    # allow LAN IPs like http://192.168.1.101:3000
    allow_origin_regex=r"^http://(localhost|127\\.0\\.0\\.1|192\\.168\\.\\d+\\.\\d+)(:\\d+)?$",
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return RedirectResponse(url="/login")


@app.get("/login")
def page_login():
    return FileResponse(str(FRONTEND_DIR / "login.html"))


@app.get("/lobby")
def page_lobby():
    return FileResponse(str(FRONTEND_DIR / "lobby.html"))


@app.get("/chat")
def page_chat():
    return FileResponse(str(FRONTEND_DIR / "chat.html"))


@app.get("/config")
def config(request: Request):
    """Frontend reads base URLs from here when served by backend."""
    base_env = os.environ.get("SECURECHAT_BACKEND_BASE_URL", "").rstrip("/")
    base_url = base_env or str(request.base_url).rstrip("/")
    if base_url.startswith("https://"):
        ws_url = "wss://" + base_url[len("https://") :]
    elif base_url.startswith("http://"):
        ws_url = "ws://" + base_url[len("http://") :]
    else:
        ws_url = base_url.replace("http", "ws", 1)
    return JSONResponse({"baseUrl": base_url, "wsUrl": ws_url})


@app.on_event("startup")
def _startup() -> None:
    init_db()


def get_db() -> Session:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


bearer = HTTPBearer(auto_error=False)


def require_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if not creds or not creds.credentials:
        raise HTTPException(status_code=401, detail="Missing Authorization: Bearer <token>")
    try:
        td = decode_token(creds.credentials)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = db.query(User).filter(User.id == td.sub).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def _utcnow() -> dt.datetime:
    # Use naive UTC to avoid offset-aware vs offset-naive issues with SQLite.
    return dt.datetime.utcnow()


@app.post("/auth/register")
def register(payload: Dict[str, Any], db: Session = Depends(get_db)):
    """Create account and store public RSA key.

    payload: { username, password, publicKeySpkiB64 }
    """
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    pub = payload.get("publicKeySpkiB64")

    if not username or not password:
        raise HTTPException(400, "username and password are required")
    if len(username) > 64:
        raise HTTPException(400, "username too long")

    exists = db.query(User).filter(User.username == username).first()
    if exists:
        raise HTTPException(409, "username already exists")

    user = User(
        username=username,
        password_hash=hash_password(password),
        public_key_spki_b64=str(pub) if pub else None,
        rsa_verified=False,
    )
    db.add(user)
    db.commit()
    return {"ok": True}


@app.post("/auth/login")
def login(payload: Dict[str, Any], db: Session = Depends(get_db)):
    """Password login (returns JWT). payload: { username, password }"""
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))

    user = db.query(User).filter(User.username == username).first()
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(401, "Invalid username or password")

    user.last_login_at = _utcnow()
    db.commit()

    token = create_access_token(sub=user.id, username=user.username)
    return {"access_token": token, "token_type": "bearer", "rsa_verified": user.rsa_verified}


@app.get("/users")
def list_users(user: User = Depends(require_user), db: Session = Depends(get_db)):
    # minimal list (no secrets)
    rows = db.query(User.username).order_by(User.username.asc()).all()
    return {"users": [r[0] for r in rows]}


@app.get("/keys/{username}")
def get_public_key(username: str, _: User = Depends(require_user), db: Session = Depends(get_db)):
    u = db.query(User).filter(User.username == username).first()
    return {"publicKeySpkiB64": u.public_key_spki_b64 if u else None}


@app.post("/auth/rsa-challenge")
def rsa_challenge(current: User = Depends(require_user), db: Session = Depends(get_db)):
    """RSA proof-of-possession using the *existing* RSA-OAEP key pair.

    Server generates a random nonce and encrypts it using the user's stored public key.
    Client must decrypt (with their private key) and return the plaintext to /auth/rsa-verify.
    """
    if not current.public_key_spki_b64:
        raise HTTPException(400, "No public key registered for this user")

    nonce = secrets.token_bytes(32)
    nonce_sha = hashlib.sha256(nonce).hexdigest()
    expires_at = _utcnow() + dt.timedelta(minutes=5)

    ch = RSAChallenge(user_id=current.id, nonce_sha256_hex=nonce_sha, expires_at=expires_at, used=False)
    db.add(ch)
    db.commit()

    wrapped = rsa_oaep_encrypt_b64(public_key_spki_b64=current.public_key_spki_b64, plaintext=nonce)
    return {"challengeId": ch.id, "wrappedNonceB64": wrapped, "expiresInSeconds": 300}


@app.post("/auth/rsa-verify")
def rsa_verify(payload: Dict[str, Any], current: User = Depends(require_user), db: Session = Depends(get_db)):
    """payload: { challengeId, nonceB64 }"""
    challenge_id = str(payload.get("challengeId", "")).strip()
    nonce_b64 = str(payload.get("nonceB64", "")).strip()
    if not challenge_id or not nonce_b64:
        raise HTTPException(400, "challengeId and nonceB64 are required")

    ch = db.query(RSAChallenge).filter(RSAChallenge.id == challenge_id, RSAChallenge.user_id == current.id).first()
    if not ch:
        raise HTTPException(404, "Challenge not found")
    if ch.used:
        raise HTTPException(400, "Challenge already used")
    exp = ch.expires_at
    # SQLite may return naive datetimes even when timezone=True.
    if getattr(exp, "tzinfo", None) is not None:
        exp = exp.astimezone(dt.timezone.utc).replace(tzinfo=None)
    if _utcnow() > exp:
        raise HTTPException(400, "Challenge expired")

    try:
        nonce = base64.b64decode(nonce_b64)
    except Exception:
        raise HTTPException(400, "nonceB64 is not valid base64")

    if hashlib.sha256(nonce).hexdigest() != ch.nonce_sha256_hex:
        raise HTTPException(401, "RSA verification failed")

    ch.used = True
    current.rsa_verified = True
    db.commit()
    return {"ok": True, "rsa_verified": True}


# username -> websocket
clients: Dict[str, WebSocket] = {}


def _user_from_ws_token(token: str, db: Session) -> User:
    td = decode_token(token)
    user = db.query(User).filter(User.id == td.sub).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


@app.websocket("/ws")
async def ws(ws: WebSocket):
    # token passed as query param: /ws?token=...
    token = ws.query_params.get("token")
    if not token:
        await ws.close(code=4401)
        return

    db = SessionLocal()
    try:
        try:
            user = _user_from_ws_token(token, db)
        except Exception:
            await ws.close(code=4401)
            return

        # optional: enforce RSA proof-of-possession before chat
        if not user.rsa_verified:
            await ws.close(code=4403)
            return

        await ws.accept()
        clients[user.username] = ws

        try:
            while True:
                msg = await ws.receive_json()

                # enforce sender identity server-side
                msg["from"] = user.username
                print(msg)
                to = msg.get("to")
                if isinstance(to, str) and to in clients:
                    await clients[to].send_json(msg)
        except WebSocketDisconnect:
            print(clients,len(clients))
            #clients[to].send_json(msg)
            #clients.pop(user.username, None)
            pass
        finally:
            if clients.get(user.username) is ws:
                clients.pop(user.username, None)
    finally:
        db.close()
