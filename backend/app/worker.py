"""Correlation worker: Redis Stream consumer group -> CorrelationEngine -> Alerts.

Run standalone:  python -m app.worker
Guarantees: at-least-once processing (ACK only after the batch is handled, stale
pending messages reclaimed with XAUTOCLAIM on start), poison messages go to a DLQ.
"""
from __future__ import annotations

import json
import os
import signal
import socket
import threading
import time

import structlog

from app.engine.correlation import CorrelationEngine
from app.extensions import ext, get_redis, get_stream
from app.services import alerts as alert_service
from app.services.rules import current_rules_version, load_enabled_specs

log = structlog.get_logger(__name__)
HEARTBEAT_KEY = "siem:worker:heartbeat"


class CorrelationWorker:
    def __init__(self, consumer_name: str | None = None, rules_poll_seconds: float = 3.0):
        self.cfg = ext.config
        self.stream = get_stream()
        self.consumer = consumer_name or f"{socket.gethostname()}-{os.getpid()}"
        self.engine = CorrelationEngine()
        self.rules_version = -1
        self.rules_poll_seconds = rules_poll_seconds
        self._last_rules_check = 0.0
        self._stop = threading.Event()
        self.processed = 0
        self.alerts_created = 0

    # ------------------------------------------------------------------ lifecycle
    def stop(self, *_: object) -> None:
        self._stop.set()

    def reload_rules_if_changed(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_rules_check < self.rules_poll_seconds:
            return
        self._last_rules_check = now
        version = current_rules_version()
        if force or version != self.rules_version:
            specs = load_enabled_specs()
            self.engine.load_rules(specs)
            self.rules_version = version
            log.info("worker.rules_loaded", count=len(specs), version=version)

    def heartbeat(self) -> None:
        stats = self.engine.stats()
        stats.update(consumer=self.consumer, processed_total=self.processed, alerts_created=self.alerts_created,
                     at=time.time())
        get_redis().set(HEARTBEAT_KEY, json.dumps(stats, default=str), ex=30)

    # ------------------------------------------------------------------ processing
    def handle(self, messages) -> None:
        ack_ids = []
        for msg in messages:
            try:
                if "_invalid" in msg.data:
                    raise ValueError("undecodable payload")
                for cand in self.engine.process(msg.data):
                    alert_service.create_from_candidate(cand)
                    self.alerts_created += 1
            except Exception as exc:
                log.exception("worker.message_failed", msg_id=msg.id)
                try:
                    self.stream.publish(self.cfg.DLQ_STREAM, {"msg_id": msg.id, "error": str(exc)[:500],
                                                              "data": msg.data})
                except Exception:  # pragma: no cover
                    log.exception("worker.dlq_failed")
            ack_ids.append(msg.id)
            self.processed += 1
        self.stream.ack(self.cfg.LOG_STREAM, self.cfg.CONSUMER_GROUP, *ack_ids)

    def run_once(self, block_ms: int = 2000) -> int:
        self.reload_rules_if_changed()
        msgs = self.stream.read_group(self.cfg.LOG_STREAM, self.cfg.CONSUMER_GROUP, self.consumer, count=200,
                                      block_ms=block_ms)
        if msgs:
            self.handle(msgs)
        return len(msgs)

    def run(self) -> None:
        self.stream.ensure_group(self.cfg.LOG_STREAM, self.cfg.CONSUMER_GROUP, start_id="0")
        self.reload_rules_if_changed(force=True)
        stale = self.stream.claim_stale(self.cfg.LOG_STREAM, self.cfg.CONSUMER_GROUP, self.consumer)
        if stale:
            log.info("worker.reclaimed", count=len(stale))
            self.handle(stale)
        log.info("worker.started", consumer=self.consumer, stream=self.cfg.LOG_STREAM)
        last_hb = 0.0
        while not self._stop.is_set():
            try:
                self.run_once()
                if time.monotonic() - last_hb > 5:
                    self.heartbeat()
                    last_hb = time.monotonic()
            except Exception:
                log.exception("worker.loop_error")
                self._stop.wait(2)
        log.info("worker.stopped", processed=self.processed)


def start_background_worker() -> CorrelationWorker:
    w = CorrelationWorker()
    threading.Thread(target=w.run, name="correlation-worker", daemon=True).start()
    return w


def main() -> None:  # pragma: no cover - process entrypoint
    from app import create_app

    create_app(seed=False, start_worker=False)
    w = CorrelationWorker()
    signal.signal(signal.SIGTERM, w.stop)
    signal.signal(signal.SIGINT, w.stop)
    w.run()


if __name__ == "__main__":  # pragma: no cover
    main()
