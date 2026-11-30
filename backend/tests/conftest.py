from __future__ import annotations

import fakeredis
import mongoengine as me
import pytest

from app import create_app
from app.config import load_config


@pytest.fixture()
def app(tmp_path):
    cfg = load_config(MONGO_URI="mongomock://localhost", TESTING=True, JWT_SECRET="test-secret-" + "x" * 32,
                      SEED_ON_STARTUP=True, RUN_EMBEDDED_WORKER=False)
    application = create_app(cfg, redis_client=fakeredis.FakeRedis())
    yield application
    me.connection.get_db().client.drop_database("siem_test")
    me.disconnect_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def _login(client, email, password):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.get_json()
    return {"Authorization": f"Bearer {r.get_json()['access_token']}"}


@pytest.fixture()
def admin_headers(client):
    return _login(client, "admin@siem.local", "Admin@12345")


@pytest.fixture()
def analyst_headers(client):
    return _login(client, "analyst@siem.local", "Analyst@12345")


@pytest.fixture()
def worker(app):
    from app.worker import CorrelationWorker

    w = CorrelationWorker(consumer_name="test-worker", rules_poll_seconds=0)
    w.stream.ensure_group(w.cfg.LOG_STREAM, w.cfg.CONSUMER_GROUP, start_id="0")
    w.reload_rules_if_changed(force=True)
    return w


def drain(worker, rounds: int = 20) -> None:
    """Process everything currently in the log stream."""
    for _ in range(rounds):
        if worker.run_once(block_ms=1) == 0:
            break
