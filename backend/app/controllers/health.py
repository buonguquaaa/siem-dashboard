from __future__ import annotations

import json

from flask import Blueprint, current_app, jsonify
from mongoengine.connection import get_db

from app.extensions import get_redis, get_stream
from app.security import require_auth

bp = Blueprint("health", __name__)


@bp.get("/health")
def health():
    """Liveness/readiness probe (no auth): checks MongoDB and Redis."""
    status = {"mongodb": "ok", "redis": "ok"}
    try:
        get_db().command("ping")
    except Exception:
        status["mongodb"] = "down"
    try:
        get_redis().ping()
    except Exception:
        status["redis"] = "down"
    healthy = all(v == "ok" for v in status.values())
    return jsonify({"status": "ok" if healthy else "degraded", **status}), 200 if healthy else 503


@bp.get("/pipeline/status")
@require_auth()
def pipeline_status():
    """Pipeline observability: stream lengths, consumer lag, worker heartbeat."""
    cfg = current_app.config["SIEM"]
    s = get_stream()
    hb = get_redis().get("siem:worker:heartbeat")
    return jsonify({
        "log_stream": s.info(cfg.LOG_STREAM, cfg.CONSUMER_GROUP),
        "alert_stream": s.info(cfg.ALERT_STREAM),
        "dlq": s.info(cfg.DLQ_STREAM),
        "worker": json.loads(hb) if hb else None,
        "worker_online": hb is not None,
    })
