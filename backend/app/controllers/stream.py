"""Server-Sent Events: live alert feed backed by the `alerts_stream` Redis Stream.

Clients reconnect with the standard `Last-Event-ID` header and resume exactly
where they left off (stream IDs are used as SSE event IDs).
"""
from __future__ import annotations

import json
import re
import time

import redis
import structlog
from flask import Blueprint, Response, current_app, request, stream_with_context

from app.errors import APIError
from app.extensions import get_stream
from app.security import user_from_stream_ticket

bp = Blueprint("stream", __name__)
log = structlog.get_logger(__name__)
_STREAM_ID = re.compile(r"^\d+-\d+$")


@bp.get("/stream/alerts")
def stream_alerts():
    ticket = request.args.get("ticket")
    if not ticket:
        raise APIError(401, "unauthorized", "ticket query parameter required (POST /stream/ticket)")
    user = user_from_stream_ticket(ticket)
    cfg = current_app.config["SIEM"]
    stream = get_stream()
    last_id = request.headers.get("Last-Event-ID") or request.args.get("last_id") or "$"
    if last_id != "$" and not _STREAM_ID.match(last_id):
        last_id = "$"
    if last_id == "$":
        last_id = stream.last_id(cfg.ALERT_STREAM)
    block_ms = 10000 if not cfg.TESTING else 50
    max_seconds = float(request.args.get("max_seconds", 0) or 0) if cfg.TESTING else 0

    @stream_with_context
    def gen():
        nonlocal last_id
        started = time.monotonic()
        log.info("sse.connected", user=user.email)
        yield f"retry: 3000\nevent: hello\ndata: {json.dumps({'user': user.username})}\n\n"
        try:
            while True:
                try:
                    msgs = stream.tail(cfg.ALERT_STREAM, last_id=last_id, block_ms=block_ms)
                except (redis.TimeoutError, redis.ConnectionError):
                    # A transient Redis hiccup must not drop the client: keep the
                    # connection open and retry from the same stream position.
                    log.warning("sse.redis_retry", user=user.email)
                    msgs = []
                    time.sleep(0.5)
                if not msgs:
                    yield ": keep-alive\n\n"  # comment frame keeps proxies from closing idle connections
                for m in msgs:
                    last_id = m.id
                    kind = m.data.get("type", "alert.created")
                    yield f"id: {m.id}\nevent: {kind}\ndata: {json.dumps(m.data.get('alert', m.data))}\n\n"
                if max_seconds and time.monotonic() - started > max_seconds:
                    return
        finally:
            log.info("sse.disconnected", user=user.email)

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"})
