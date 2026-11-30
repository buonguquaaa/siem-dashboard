from __future__ import annotations

from datetime import datetime, timezone

import mongoengine as me

ROLES = ("admin", "analyst")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(me.Document):
    email = me.EmailField(required=True, unique=True)
    username = me.StringField(required=True, max_length=64)
    password_hash = me.StringField(required=True)
    role = me.StringField(choices=ROLES, default="analyst")
    is_active = me.BooleanField(default=True)
    created_at = me.DateTimeField(default=utcnow)
    last_login_at = me.DateTimeField()

    meta = {"collection": "users", "indexes": ["email"]}

    def to_public(self) -> dict:
        return {
            "id": str(self.id),
            "email": self.email,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
