from __future__ import annotations

"""Auth helpers.

We use bcrypt directly (instead of passlib) to avoid backend/version
compatibility issues that some environments hit (especially around
passlib's bcrypt backend detection).

Note: bcrypt only uses the first 72 bytes of the input password.
To avoid surprises, we pre-hash long passwords with SHA-256.
"""

import hashlib
import os
import time
from dataclasses import dataclass
from typing import Any, Dict

import bcrypt
from jose import jwt


JWT_SECRET = os.environ.get("SECURECHAT_JWT_SECRET", "change-me-in-prod")
JWT_ALG = "HS256"
JWT_EXPIRES_SECONDS = int(os.environ.get("SECURECHAT_JWT_EXP_SECONDS", "86400"))


def _normalize_password(password: str) -> bytes:
    b = password.encode("utf-8")
    if len(b) <= 72:
        return b
    # bcrypt truncates >72 bytes; pre-hash instead.
    return hashlib.sha256(b).digest()


def hash_password(password: str) -> str:
    secret = _normalize_password(password)
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(secret, salt).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        secret = _normalize_password(password)
        return bcrypt.checkpw(secret, hashed.encode("utf-8"))
    except Exception:
        return False


def create_access_token(*, sub: str, username: str) -> str:
    now = int(time.time())
    payload = {
        "sub": sub,
        "username": username,
        "iat": now,
        "exp": now + JWT_EXPIRES_SECONDS,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


@dataclass
class TokenData:
    sub: str
    username: str


def decode_token(token: str) -> TokenData:
    payload: Dict[str, Any] = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    return TokenData(sub=str(payload["sub"]), username=str(payload["username"]))
