"""SIEM Dashboard backend — Flask application factory."""
from __future__ import annotations

import time

import structlog
from flask import Flask, g, request
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Config, load_config
from .controllers import register_blueprints
from .errors import register_error_handlers
from .extensions import ext, init_mongo, init_redis
from .logging_setup import configure_logging

log = structlog.get_logger(__name__)


def create_app(config: Config | None = None, *, redis_client=None, seed: bool | None = None,
               start_worker: bool | None = None) -> Flask:
    cfg = config or load_config()
    configure_logging(cfg.ENV)
    app = Flask(__name__)
    app.config["SIEM"] = cfg
    app.config["MAX_CONTENT_LENGTH"] = cfg.MAX_IMPORT_BYTES + 1024 * 1024
    app.config["TESTING"] = cfg.TESTING
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)  # trust nginx X-Forwarded-*

    init_mongo(cfg)
    init_redis(cfg, redis_client)
    register_error_handlers(app)
    register_blueprints(app)

    @app.before_request
    def _start_timer():
        g._t0 = time.perf_counter()

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.path != "/api/v1/stream/alerts" and not cfg.TESTING:
            log.info("http.request", method=request.method, path=request.path, status=resp.status_code,
                     ms=round((time.perf_counter() - g.get("_t0", time.perf_counter())) * 1000, 1))
        return resp

    if seed if seed is not None else cfg.SEED_ON_STARTUP:
        from .services.seed import seed_all

        try:
            seed_all()
        except Exception:  # pragma: no cover - concurrent gunicorn workers may race on unique index
            log.warning("seed.skipped")

    ext.stream.ensure_group(cfg.LOG_STREAM, cfg.CONSUMER_GROUP, start_id="0")

    if start_worker if start_worker is not None else cfg.RUN_EMBEDDED_WORKER:
        from .worker import start_background_worker

        app.extensions["correlation_worker"] = start_background_worker()

    return app
