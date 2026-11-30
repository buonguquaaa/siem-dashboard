"""Shared clients (MongoDB connection, Redis, stream wrapper)."""
from __future__ import annotations

import mongoengine as me
import redis

from .config import Config
from .engine.streaming import EventStream


class _Ext:
    redis: redis.Redis | None = None
    stream: EventStream | None = None
    config: Config | None = None


ext = _Ext()


def init_mongo(cfg: Config) -> None:
    me.disconnect_all()
    if cfg.MONGO_URI.startswith("mongomock://"):
        import mongomock

        me.connect(host="mongodb://localhost", db="siem_test", mongo_client_class=mongomock.MongoClient,
                   uuidRepresentation="standard")
    else:
        me.connect(host=cfg.MONGO_URI, uuidRepresentation="standard", tz_aware=True,
                   serverSelectionTimeoutMS=5000)


def init_redis(cfg: Config, client: redis.Redis | None = None) -> None:
    ext.redis = client or redis.Redis.from_url(cfg.REDIS_URL, decode_responses=False, health_check_interval=30)
    ext.stream = EventStream(ext.redis, maxlen=cfg.STREAM_MAXLEN)
    ext.config = cfg


def get_stream() -> EventStream:
    assert ext.stream is not None, "Redis not initialised"
    return ext.stream


def get_redis() -> redis.Redis:
    assert ext.redis is not None, "Redis not initialised"
    return ext.redis
