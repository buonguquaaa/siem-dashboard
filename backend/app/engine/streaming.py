"""Thin, testable wrapper around Redis Streams.

Messages are stored as a single `data` field containing JSON, which keeps
nested structures intact and makes the payload schema explicit.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Iterable

import redis
import structlog

log = structlog.get_logger(__name__)


def _default(o: Any) -> Any:
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if hasattr(o, "__str__"):
        return str(o)
    raise TypeError(type(o))  # pragma: no cover


def dumps(payload: dict[str, Any]) -> str:
    return json.dumps(payload, default=_default, separators=(",", ":"))


@dataclass
class StreamMessage:
    stream: str
    id: str
    data: dict[str, Any]


class EventStream:
    def __init__(self, client: redis.Redis, maxlen: int = 100_000):
        self.r = client
        self.maxlen = maxlen

    # ---------------------------------------------------------------- produce
    def publish(self, stream: str, payload: dict[str, Any]) -> str:
        return self._decode(self.r.xadd(stream, {"data": dumps(payload)}, maxlen=self.maxlen, approximate=True))

    def publish_many(self, stream: str, payloads: Iterable[dict[str, Any]]) -> int:
        pipe = self.r.pipeline(transaction=False)
        n = 0
        for p in payloads:
            pipe.xadd(stream, {"data": dumps(p)}, maxlen=self.maxlen, approximate=True)
            n += 1
        if n:
            pipe.execute()
        return n

    # ---------------------------------------------------------------- consumer groups
    def ensure_group(self, stream: str, group: str, start_id: str = "0") -> None:
        try:
            self.r.xgroup_create(stream, group, id=start_id, mkstream=True)
            log.info("stream.group_created", stream=stream, group=group)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def read_group(self, stream: str, group: str, consumer: str, count: int = 100,
                   block_ms: int = 2000) -> list[StreamMessage]:
        resp = self.r.xreadgroup(group, consumer, {stream: ">"}, count=count, block=block_ms)
        return self._parse(resp)

    def claim_stale(self, stream: str, group: str, consumer: str, min_idle_ms: int = 60_000,
                    count: int = 100) -> list[StreamMessage]:
        """Take over messages a crashed consumer left un-ACKed (at-least-once delivery)."""
        try:
            resp = self.r.xautoclaim(stream, group, consumer, min_idle_time=min_idle_ms, start_id="0-0", count=count)
        except redis.ResponseError:  # pragma: no cover - very old redis
            return []
        entries = resp[1] if len(resp) > 1 else []
        return [self._to_msg(stream, mid, fields) for mid, fields in entries if fields]

    def ack(self, stream: str, group: str, *ids: str) -> int:
        return int(self.r.xack(stream, group, *ids)) if ids else 0

    # ---------------------------------------------------------------- tail (SSE)
    def tail(self, stream: str, last_id: str = "$", count: int = 50, block_ms: int = 15000) -> list[StreamMessage]:
        resp = self.r.xread({stream: last_id}, count=count, block=block_ms)
        return self._parse(resp)

    def last_id(self, stream: str) -> str:
        entries = self.r.xrevrange(stream, count=1)
        return self._decode(entries[0][0]) if entries else "0-0"

    def info(self, stream: str, group: str | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {"stream": stream, "length": 0}
        try:
            out["length"] = int(self.r.xlen(stream))
            if group:
                for g in self.r.xinfo_groups(stream):
                    name = self._decode(g.get("name") or g.get(b"name"))
                    if name == group:
                        out["pending"] = int(g.get("pending") or g.get(b"pending") or 0)
                        lag = g.get("lag") if "lag" in g else g.get(b"lag")
                        out["lag"] = int(lag) if lag is not None else None
        except redis.ResponseError:
            pass
        return out

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _decode(v: Any) -> str:
        return v.decode() if isinstance(v, bytes) else str(v)

    def _to_msg(self, stream: Any, mid: Any, fields: dict) -> StreamMessage:
        raw = fields.get("data") if "data" in fields else fields.get(b"data")
        try:
            data = json.loads(raw) if raw is not None else {}
        except (TypeError, json.JSONDecodeError):
            data = {"_invalid": self._decode(raw)}
        return StreamMessage(stream=self._decode(stream), id=self._decode(mid), data=data)

    def _parse(self, resp: Any) -> list[StreamMessage]:
        out: list[StreamMessage] = []
        for stream, entries in resp or []:
            for mid, fields in entries:
                out.append(self._to_msg(stream, mid, fields))
        return out
