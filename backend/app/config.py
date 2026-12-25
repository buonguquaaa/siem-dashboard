"""Application configuration loaded from environment variables."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field


def _bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Config:
    ENV: str = field(default_factory=lambda: os.getenv("SIEM_ENV", "development"))
    MONGO_URI: str = field(default_factory=lambda: os.getenv("MONGO_URI", "mongodb://localhost:27017/siem"))
    REDIS_URL: str = field(default_factory=lambda: os.getenv("REDIS_URL", "redis://localhost:6379/0"))

    # JWT — in production SIEM_JWT_SECRET must be set; dev falls back to a random per-process secret.
    JWT_SECRET: str = field(default_factory=lambda: os.getenv("SIEM_JWT_SECRET") or secrets.token_urlsafe(48))
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TTL_MINUTES: int = field(default_factory=lambda: int(os.getenv("JWT_ACCESS_TTL_MINUTES", "480")))
    STREAM_TICKET_TTL_SECONDS: int = 60

    # Redis Streams
    LOG_STREAM: str = "log_events_stream"
    ALERT_STREAM: str = "alerts_stream"
    DLQ_STREAM: str = "log_events_dlq"
    CONSUMER_GROUP: str = "correlation_engine"
    STREAM_MAXLEN: int = field(default_factory=lambda: int(os.getenv("STREAM_MAXLEN", "100000")))

    # Ingestion limits
    MAX_BATCH_SIZE: int = 5000
    MAX_IMPORT_BYTES: int = 20 * 1024 * 1024

    # Login brute-force protection for the dashboard itself
    LOGIN_MAX_FAILURES: int = 5
    LOGIN_LOCKOUT_SECONDS: int = 300

    # Self-service sign-up hands out the analyst role, so it stays off unless asked for
    ALLOW_REGISTRATION: bool = field(default_factory=lambda: _bool("ALLOW_REGISTRATION", False))

    SEED_ON_STARTUP: bool = field(default_factory=lambda: _bool("SEED_ON_STARTUP", True))
    RUN_EMBEDDED_WORKER: bool = field(default_factory=lambda: _bool("RUN_EMBEDDED_WORKER", False))
    SCENARIOS_DIR: str = field(
        default_factory=lambda: os.getenv(
            "SCENARIOS_DIR", os.path.join(os.path.dirname(os.path.dirname(__file__)), "scenarios")
        )
    )
    CORS_ORIGINS: str = field(default_factory=lambda: os.getenv("CORS_ORIGINS", "http://localhost:5173"))
    TESTING: bool = False


def load_config(**overrides) -> Config:
    cfg = Config()
    for k, v in overrides.items():
        setattr(cfg, k, v)
    return cfg
