from __future__ import annotations

from datetime import timedelta

import structlog
from flask import Blueprint, current_app, jsonify, request

from app.engine.timeutil import utcnow
from app.errors import APIError
from app.extensions import get_redis
from app.models import User
from app.schemas import LoginRequest, RegisterRequest
from app.security import create_token, current_user, hash_password, needs_rehash, require_auth, verify_password
from app.services.ingestion import ingest

from .common import parse_body

bp = Blueprint("auth", __name__)
log = structlog.get_logger(__name__)


def _client_ip() -> str:
    return request.remote_addr or "0.0.0.0"


def _lock_key(email: str) -> str:
    return f"siem:login_fail:{_client_ip()}:{email.lower()}"


def _self_monitor(event_type: str, email: str) -> None:
    """Feed the dashboard's own auth events into the SIEM (eat your own dog food)."""
    try:
        ingest([{"event_type": event_type, "username": email, "source_ip": _client_ip(), "hostname": "siem-dashboard",
                 "action": "failure" if event_type == "login_failure" else "success",
                 "message": f"SIEM dashboard login {event_type.split('_')[1]} for {email}", "service": "siem-web"}],
               "auth", ingest_source="internal")
    except Exception:  # never block login on monitoring
        log.exception("auth.self_monitor_failed")


@bp.get("/auth/options")
def auth_options():
    """Public: lets the login page hide the sign-up tab when registration is off."""
    return jsonify({"registration_open": current_app.config["SIEM"].ALLOW_REGISTRATION})


@bp.post("/auth/register")
def register():
    if not current_app.config["SIEM"].ALLOW_REGISTRATION:
        raise APIError(403, "registration_closed", "Đăng ký đang tắt. Liên hệ quản trị viên để được cấp tài khoản")
    body = parse_body(RegisterRequest)
    if User.objects(email=body.email.lower()).first():
        raise APIError(409, "email_taken", "Email này đã được đăng ký")
    user = User(email=body.email.lower(), username=body.username, password_hash=hash_password(body.password),
                role="analyst").save()
    log.info("auth.registered", user=user.email)
    return jsonify({"user": user.to_public(), "access_token": create_token(user), "token_type": "Bearer"}), 201


@bp.post("/auth/login")
def login():
    cfg = current_app.config["SIEM"]
    body = parse_body(LoginRequest)
    email = body.email.strip().lower()
    r = get_redis()
    key = _lock_key(email)
    failures = int(r.get(key) or 0)
    if failures >= cfg.LOGIN_MAX_FAILURES:
        ttl = r.ttl(key)
        raise APIError(429, "too_many_attempts", f"Sai mật khẩu quá nhiều lần. Thử lại sau {max(ttl, 1)} giây")

    user = User.objects(email=email).first()
    if not verify_password(user.password_hash if user else None, body.password) or not user.is_active:
        pipe = r.pipeline()
        pipe.incr(key)
        pipe.expire(key, cfg.LOGIN_LOCKOUT_SECONDS)
        pipe.execute()
        _self_monitor("login_failure", email)
        raise APIError(401, "invalid_credentials", "Email hoặc mật khẩu không đúng")

    r.delete(key)
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.last_login_at = utcnow()
    user.save()
    _self_monitor("login_success", email)
    return jsonify({"user": user.to_public(), "access_token": create_token(user), "token_type": "Bearer",
                    "expires_in": cfg.JWT_ACCESS_TTL_MINUTES * 60})


@bp.get("/auth/me")
@require_auth()
def me():
    return jsonify({"user": current_user().to_public()})


@bp.post("/stream/ticket")
@require_auth()
def stream_ticket():
    """Short-lived token for EventSource (which cannot send Authorization headers)."""
    cfg = current_app.config["SIEM"]
    ticket = create_token(current_user(), kind="stream", ttl=timedelta(seconds=cfg.STREAM_TICKET_TTL_SECONDS))
    return jsonify({"ticket": ticket, "expires_in": cfg.STREAM_TICKET_TTL_SECONDS})
