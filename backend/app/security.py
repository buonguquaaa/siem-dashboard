"""Authentication: Argon2id password hashing + JWT (HS256) with role-based access."""
from __future__ import annotations

from datetime import timedelta
from functools import wraps
from typing import Callable

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import current_app, g, request

from .engine.timeutil import utcnow
from .errors import APIError
from .models import User

_ph = PasswordHasher()  # argon2id, library defaults (memory-hard)
# Pre-computed hash used to equalise timing when the user does not exist.
_DUMMY_HASH = _ph.hash("timing-equaliser")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _ph.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _ph.check_needs_rehash(password_hash)


def _cfg():
    return current_app.config["SIEM"]


def create_token(user: User, *, kind: str = "access", ttl: timedelta | None = None) -> str:
    cfg = _cfg()
    now = utcnow()
    ttl = ttl or timedelta(minutes=cfg.JWT_ACCESS_TTL_MINUTES)
    payload = {"sub": str(user.id), "role": user.role, "typ": kind, "iat": now, "nbf": now, "exp": now + ttl,
               "iss": "siem-dashboard"}
    return jwt.encode(payload, cfg.JWT_SECRET, algorithm=cfg.JWT_ALGORITHM)


def decode_token(token: str, kind: str = "access") -> dict:
    cfg = _cfg()
    try:
        payload = jwt.decode(token, cfg.JWT_SECRET, algorithms=[cfg.JWT_ALGORITHM], issuer="siem-dashboard",
                             options={"require": ["exp", "sub", "typ"]})
    except jwt.ExpiredSignatureError as exc:
        raise APIError(401, "token_expired", "Phiên đăng nhập đã hết hạn") from exc
    except jwt.InvalidTokenError as exc:
        raise APIError(401, "invalid_token", "Token không hợp lệ") from exc
    if payload.get("typ") != kind:
        raise APIError(401, "invalid_token", "Sai loại token")
    return payload


def _load_user(payload: dict) -> User:
    user = User.objects(id=payload["sub"]).first()
    if not user or not user.is_active:
        raise APIError(401, "invalid_token", "Tài khoản không tồn tại hoặc đã bị khóa")
    return user


def require_auth(*roles: str) -> Callable:
    """Decorator: requires a valid Bearer access token; optionally restricts to roles."""

    def deco(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                raise APIError(401, "unauthorized", "Chưa đăng nhập (thiếu token)")
            user = _load_user(decode_token(header[7:].strip()))
            if roles and user.role not in roles:
                raise APIError(403, "forbidden", f"Cần quyền: {', '.join(roles)}")
            g.user = user
            return fn(*args, **kwargs)

        return wrapper

    return deco


def user_from_stream_ticket(ticket: str) -> User:
    return _load_user(decode_token(ticket, kind="stream"))


def current_user() -> User:
    return g.user
