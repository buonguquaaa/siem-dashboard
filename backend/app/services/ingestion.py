"""Ingestion pipeline: normalize -> classify severity -> persist (MongoDB) -> publish (Redis Stream).

Every source of events (API, file import, scenario runner, self-monitoring) goes
through `ingest()`, so the correlation engine sees exactly the same data shape.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

import structlog

from app.engine import parsers
from app.engine.normalizer import NormalizationError, NormalizedEvent, normalize
from app.extensions import ext, get_stream
from app.models import LogEvent

log = structlog.get_logger(__name__)


@dataclass
class IngestResult:
    accepted: int = 0
    rejected: int = 0
    event_ids: list[str] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)

    def merge(self, other: "IngestResult", keep_ids: bool = True) -> None:
        self.accepted += other.accepted
        self.rejected += other.rejected
        if keep_ids:
            self.event_ids.extend(other.event_ids)
        if len(self.errors) < 50:
            self.errors.extend(other.errors[: 50 - len(self.errors)])

    def to_dict(self) -> dict[str, Any]:
        return {"accepted": self.accepted, "rejected": self.rejected, "event_ids": self.event_ids[:1000],
                "errors": self.errors[:50]}


def _to_document(ev: NormalizedEvent, ingest_source: str) -> LogEvent:
    rec = ev.to_record()
    return LogEvent(ingest_source=ingest_source, **rec)


def stream_payload(doc: LogEvent) -> dict[str, Any]:
    return doc.to_dict()


def ingest(raws: Iterable[dict[str, Any] | str], source_type: str | None = None, *, ingest_source: str = "api",
           default_year: int | None = None, publish: bool = True) -> IngestResult:
    result = IngestResult()
    docs: list[LogEvent] = []
    for idx, raw in enumerate(raws):
        try:
            ev = normalize(raw, source_type, default_year=default_year)
        except (NormalizationError, ValueError, TypeError) as exc:
            result.rejected += 1
            if len(result.errors) < 50:
                result.errors.append({"index": idx, "error": str(exc)[:300]})
            continue
        docs.append(_to_document(ev, ingest_source))
    if not docs:
        return result
    saved = LogEvent.objects.insert(docs, load_bulk=False) if len(docs) > 1 else [docs[0].save().id]
    # insert(load_bulk=False) returns ObjectIds and sets them on the docs.
    for doc, oid in zip(docs, saved):
        if doc.id is None:
            doc.id = oid
    result.accepted = len(docs)
    result.event_ids = [str(d.id) for d in docs]
    if publish:
        cfg = ext.config
        get_stream().publish_many(cfg.LOG_STREAM, (stream_payload(d) for d in docs))
    log.info("ingest.batch", source=ingest_source, accepted=result.accepted, rejected=result.rejected)
    return result


def _iter_file(text: str, fmt: str) -> Iterator[tuple[dict[str, Any] | str, str | None]]:
    """Yield (raw, source_type) pairs for a file of the given format."""
    if fmt == "eve_json":
        for rec in parsers.iter_eve_json(text):
            yield rec, "ids"
    elif fmt == "ndjson":
        for rec in parsers.iter_eve_json(text):
            yield rec, rec.get("source_type") or "generic"
    else:
        st = "firewall" if fmt == "iptables" else "auth"
        for line in text.splitlines():
            if line.strip():
                yield line, st


def import_file(filename: str, content: bytes, fmt: str | None = None, *, batch_size: int = 1000,
                default_year: int | None = None) -> dict[str, Any]:
    text = content.decode("utf-8", errors="replace")
    fmt = fmt or parsers.detect_file_format(filename, text[:8192])
    total = IngestResult()
    batch: list[tuple[Any, str | None]] = []

    def flush() -> None:
        by_type: dict[str | None, list[Any]] = {}
        for raw, st in batch:
            by_type.setdefault(st, []).append(raw)
        for st, items in by_type.items():
            total.merge(ingest(items, st, ingest_source=f"file:{filename[:80]}", default_year=default_year),
                        keep_ids=False)
        batch.clear()

    for pair in _iter_file(text, fmt):
        batch.append(pair)
        if len(batch) >= batch_size:
            flush()
    if batch:
        flush()
    out = total.to_dict()
    out.pop("event_ids", None)
    out.update(filename=filename, detected_format=fmt)
    return out
