"""API tests (Flask test client + mongomock + fakeredis)."""
from __future__ import annotations

import io
import json

from tests.conftest import drain

AUTH_LOG = "\n".join(
    [f"Mar  5 10:22:{i:02d} web01 sshd[2211]: Failed password for invalid user u{i} from 203.0.113.9 port 5{i:04d} ssh2"
     for i in range(12)]
    + ["Mar  5 10:23:30 web01 sshd[2299]: Accepted password for deploy from 203.0.113.9 port 51190 ssh2",
       "this line is junk"]
)


# ------------------------------------------------------------------ auth
class TestAuth:
    def test_login_and_me(self, client, analyst_headers):
        r = client.get("/api/v1/auth/me", headers=analyst_headers)
        assert r.status_code == 200 and r.get_json()["user"]["role"] == "analyst"

    def test_requires_token(self, client):
        assert client.get("/api/v1/alerts").status_code == 401
        r = client.get("/api/v1/alerts", headers={"Authorization": "Bearer garbage"})
        assert r.status_code == 401 and r.get_json()["error"]["code"] == "invalid_token"

    def test_register_validation_and_success(self, app, client):
        new = {"email": "new@corp.io", "username": "newbie", "password": "Str0ng-Passw0rd"}
        assert client.get("/api/v1/auth/options").get_json() == {"registration_open": False}
        closed = client.post("/api/v1/auth/register", json=new)
        assert closed.status_code == 403 and closed.get_json()["error"]["code"] == "registration_closed"

        app.config["SIEM"].ALLOW_REGISTRATION = True
        weak = client.post("/api/v1/auth/register", json={"email": "a@b.io", "username": "abc", "password": "short"})
        assert weak.status_code == 422
        ok = client.post("/api/v1/auth/register", json=new)
        assert ok.status_code == 201 and ok.get_json()["user"]["role"] == "analyst"
        dup = client.post("/api/v1/auth/register", json=new)
        assert dup.status_code == 409

    def test_password_is_argon2(self, app):
        from app.models import User

        assert User.objects(email="admin@siem.local").first().password_hash.startswith("$argon2id$")

    def test_lockout_after_failures_and_self_monitoring(self, client):
        for _ in range(5):
            r = client.post("/api/v1/auth/login", json={"email": "admin@siem.local", "password": "wrong"})
            assert r.status_code == 401
        r = client.post("/api/v1/auth/login", json={"email": "admin@siem.local", "password": "Admin@12345"})
        assert r.status_code == 429
        from app.models import LogEvent

        assert LogEvent.objects(hostname="siem-dashboard", event_type="login_failure").count() == 5

    def test_rbac_analyst_cannot_create_rule(self, client, analyst_headers):
        r = client.post("/api/v1/rules", headers=analyst_headers, json={})
        assert r.status_code == 403


# ------------------------------------------------------------------ logs
class TestLogs:
    def test_ingest_single_and_batch(self, client, analyst_headers):
        r = client.post("/api/v1/logs/ingest", headers=analyst_headers, json={
            "source_type": "firewall", "log": {"src_ip": "1.2.3.4", "dst_port": 22, "action": "deny"}})
        assert r.status_code == 201 and r.get_json()["accepted"] == 1
        r = client.post("/api/v1/logs/ingest", headers=analyst_headers, json={
            "source_type": "auth",
            "logs": ["Mar  5 10:22:01 web01 sshd[1]: Failed password for root from 5.6.7.8 port 1 ssh2",
                     {"event_type": "login_success", "username": "bob"}, 42]})
        assert r.status_code == 422  # 42 is not a valid item -> schema rejects
        r = client.post("/api/v1/logs/ingest", headers=analyst_headers, json={
            "source_type": "auth",
            "logs": ["Mar  5 10:22:01 web01 sshd[1]: Failed password for root from 5.6.7.8 port 1 ssh2",
                     {"event_type": "login_success", "username": "bob"}]})
        body = r.get_json()
        assert body["accepted"] == 2 and len(body["event_ids"]) == 2

    def test_ingest_requires_one_of(self, client, analyst_headers):
        r = client.post("/api/v1/logs/ingest", headers=analyst_headers, json={"source_type": "auth"})
        assert r.status_code == 422

    def test_ingest_reports_per_item_errors(self, client, analyst_headers):
        r = client.post("/api/v1/logs/ingest", headers=analyst_headers,
                        json={"source_type": "firewall", "logs": ["not a firewall line", {"src_ip": "1.1.1.1"}]})
        body = r.get_json()
        assert body["accepted"] == 1 and body["rejected"] == 1 and body["errors"][0]["index"] == 0

    def test_search_filters(self, client, analyst_headers):
        client.post("/api/v1/logs/ingest", headers=analyst_headers, json={"source_type": "dns", "logs": [
            {"src_ip": "10.0.0.1", "query": "a.example.com"}, {"src_ip": "10.0.0.2", "query": "b.example.com"}]})
        r = client.get("/api/v1/logs?source_ip=10.0.0.2", headers=analyst_headers).get_json()
        assert r["total"] == 1 and r["items"][0]["normalized"]["query"] == "b.example.com"
        r = client.get("/api/v1/logs?q=A.EXAMPLE", headers=analyst_headers).get_json()
        assert r["total"] == 1
        r = client.get("/api/v1/logs?source_type=dns&severity=info&page_size=1", headers=analyst_headers).get_json()
        assert r["total"] == 2 and len(r["items"]) == 1 and r["pages"] == 2
        assert client.get("/api/v1/logs?start=nonsense", headers=analyst_headers).status_code == 400
        f = client.get("/api/v1/logs/facets", headers=analyst_headers).get_json()
        assert "dns" in f["source_type"]

    def test_get_log_includes_raw(self, client, analyst_headers):
        r = client.post("/api/v1/logs/ingest", headers=analyst_headers,
                        json={"source_type": "generic", "log": {"foo": "bar"}}).get_json()
        d = client.get(f"/api/v1/logs/{r['event_ids'][0]}", headers=analyst_headers).get_json()
        assert d["raw"] == {"foo": "bar"}
        assert client.get("/api/v1/logs/nope", headers=analyst_headers).status_code == 404

    def test_import_auth_log_file_triggers_correlation(self, client, analyst_headers, worker):
        data = {"file": (io.BytesIO(AUTH_LOG.encode()), "auth.log"), "year": "2026"}
        r = client.post("/api/v1/logs/import-file", headers=analyst_headers, data=data,
                        content_type="multipart/form-data")
        body = r.get_json()
        assert r.status_code == 201, body
        assert body["detected_format"] == "auth_log" and body["accepted"] == 14
        drain(worker)
        alerts = client.get("/api/v1/alerts", headers=analyst_headers).get_json()["items"]
        names = {a["rule_name"] for a in alerts}
        # historical timestamps (2026-03-05) still correlate because the engine uses event time
        assert {"SSH Brute Force", "Password Spraying", "Brute Force Followed by Successful Login"} <= names

    def test_import_eve_json(self, client, analyst_headers):
        recs = [{"timestamp": "2026-03-05T10:30:00+0000", "flow_id": i, "event_type": "alert", "src_ip": "10.0.0.5",
                 "src_port": 1000 + i, "dest_ip": "8.8.4.4", "dest_port": 443, "proto": "TCP",
                 "alert": {"signature_id": 1, "signature": "ET SCAN test", "category": "x", "severity": 2}}
                for i in range(3)]
        payload = "\n".join(json.dumps(x) for x in recs).encode()
        r = client.post("/api/v1/logs/import-file", headers=analyst_headers,
                        data={"file": (io.BytesIO(payload), "eve.json")}, content_type="multipart/form-data")
        assert r.get_json()["detected_format"] == "eve_json" and r.get_json()["accepted"] == 3

    def test_import_requires_file(self, client, analyst_headers):
        r = client.post("/api/v1/logs/import-file", headers=analyst_headers, data={},
                        content_type="multipart/form-data")
        assert r.status_code == 400


# ------------------------------------------------------------------ rules
THRESHOLD_RULE = {
    "name": "Test FW denies", "rule_type": "threshold", "severity": "low", "group_by": ["source_ip"],
    "window_seconds": 60, "cooldown_seconds": 0, "mitre_techniques": ["T1046"],
    "definition": {"conditions": [{"field": "action", "op": "eq", "value": "deny"}], "count": 3},
}


class TestRules:
    def test_default_rules_seeded(self, client, analyst_headers):
        r = client.get("/api/v1/rules", headers=analyst_headers).get_json()
        types = {x["rule_type"] for x in r["items"]}
        assert r["total"] >= 15 and types == {"threshold", "sequence", "aggregation"}

    def test_crud_and_toggle(self, client, admin_headers):
        r = client.post("/api/v1/rules", headers=admin_headers, json=THRESHOLD_RULE)
        assert r.status_code == 201, r.get_json()
        rid = r.get_json()["id"]
        assert client.post("/api/v1/rules", headers=admin_headers, json=THRESHOLD_RULE).status_code == 409
        r = client.patch(f"/api/v1/rules/{rid}", headers=admin_headers, json={"severity": "high"})
        assert r.get_json()["severity"] == "high"
        r = client.post(f"/api/v1/rules/{rid}/toggle", headers=admin_headers)
        assert r.get_json()["enabled"] is False
        assert client.delete(f"/api/v1/rules/{rid}", headers=admin_headers).status_code == 204
        assert client.get(f"/api/v1/rules/{rid}", headers=admin_headers).status_code == 404

    def test_validation_errors(self, client, admin_headers):
        bad = [
            {**THRESHOLD_RULE, "name": "bad op", "definition": {"conditions": [{"field": "x", "op": "lol", "value": 1}],
                                                               "count": 2}},
            {**THRESHOLD_RULE, "name": "bad regex", "definition": {
                "conditions": [{"field": "x", "op": "regex", "value": "(["}], "count": 2}},
            {**THRESHOLD_RULE, "name": "bad count", "definition": {"conditions": [], "count": 0}},
            {**THRESHOLD_RULE, "name": "bad mitre", "mitre_techniques": ["X1"]},
            {**THRESHOLD_RULE, "name": "bad cidr", "definition": {
                "conditions": [{"field": "source_ip", "op": "in_cidr", "value": "999.0.0.0/8"}], "count": 2}},
            {"name": "bad seq", "rule_type": "sequence", "definition": {"steps": [{"conditions": [
                {"field": "a", "value": 1}]}]}},
            {"name": "bad agg", "rule_type": "aggregation", "definition": {"conditions": [], "threshold": 3}},
        ]
        for body in bad:
            r = client.post("/api/v1/rules", headers=admin_headers, json=body)
            assert r.status_code == 422, (body["name"], r.get_json())

    def test_dry_run_does_not_create_alerts(self, client, admin_headers):
        rid = client.post("/api/v1/rules", headers=admin_headers, json=THRESHOLD_RULE).get_json()["id"]
        client.post("/api/v1/logs/ingest", headers=admin_headers, json={
            "source_type": "firewall", "logs": [{"src_ip": "6.6.6.6", "dst_port": p, "action": "deny"}
                                                for p in range(7)]})
        r = client.post(f"/api/v1/rules/{rid}/test", headers=admin_headers, json={"lookback_hours": 1})
        body = r.get_json()
        assert r.status_code == 200
        assert body["events_matching_filters"] == 7 and body["would_fire"] == 2
        assert body["alerts"][0]["group_value"] == "6.6.6.6"
        assert client.get("/api/v1/alerts", headers=admin_headers).get_json()["total"] == 0

    def test_dry_run_draft(self, client, analyst_headers):
        r = client.post("/api/v1/rules/draft/test", headers=analyst_headers,
                        json={"draft": {**THRESHOLD_RULE, "name": "draft rule"}})
        assert r.status_code == 200 and r.get_json()["rule"]["id"] == "draft"

    def test_rule_change_bumps_version(self, client, admin_headers, app):
        from app.services.rules import current_rules_version

        v0 = current_rules_version()
        client.post("/api/v1/rules", headers=admin_headers, json=THRESHOLD_RULE)
        assert current_rules_version() == v0 + 1


# ------------------------------------------------------------------ alerts
def _make_alert(client, headers, worker):
    client.post("/api/v1/logs/ingest", headers=headers, json={"source_type": "auth", "logs": [
        {"event_type": "login_failure", "username": f"u{i}", "source_ip": "203.0.113.50", "hostname": "web01"}
        for i in range(10)]})
    drain(worker)
    items = client.get("/api/v1/alerts?severity=high", headers=headers).get_json()["items"]
    return next(a for a in items if a["rule_name"] == "SSH Brute Force")


class TestAlerts:
    def test_worker_creates_alert_and_publishes(self, client, analyst_headers, worker, app):
        alert = _make_alert(client, analyst_headers, worker)
        assert alert["status"] == "new" and alert["event_count"] == 10
        assert alert["mitre_techniques"] == ["T1110.001"]
        from app.extensions import get_stream

        msgs = get_stream().r.xrange(app.config["SIEM"].ALERT_STREAM)
        assert any(b"alert.created" in m[1][b"data"] for m in msgs)
        hb = client.get("/api/v1/pipeline/status", headers=analyst_headers).get_json()
        assert hb["log_stream"]["length"] >= 10

    def test_triage_lifecycle(self, client, analyst_headers, worker):
        aid = _make_alert(client, analyst_headers, worker)["id"]
        r = client.post(f"/api/v1/alerts/{aid}/status", headers=analyst_headers, json={"status": "resolved"})
        assert r.status_code == 409 and "allowed" in r.get_json()["error"]["details"]
        for st in ("acknowledged", "investigating"):
            r = client.post(f"/api/v1/alerts/{aid}/status", headers=analyst_headers, json={"status": st})
            assert r.status_code == 200 and r.get_json()["status"] == st
        r = client.post(f"/api/v1/alerts/{aid}/notes", headers=analyst_headers,
                        json={"text": "Source IP belongs to known VPS provider; blocked at edge."})
        assert r.status_code == 201
        r = client.post(f"/api/v1/alerts/{aid}/status", headers=analyst_headers,
                        json={"status": "resolved", "note": "Containment complete."})
        body = r.get_json()
        assert body["status"] == "resolved" and len(body["analyst_notes"]) == 2
        assert [h["to"] for h in body["status_history"]] == ["new", "acknowledged", "investigating", "resolved"]
        assert body["assignee"] == "tier1_analyst"
        open_ids = {a["id"] for a in client.get("/api/v1/alerts?status=open", headers=analyst_headers)
                    .get_json()["items"]}
        assert aid not in open_ids
        r = client.post(f"/api/v1/alerts/{aid}/status", headers=analyst_headers, json={"status": "investigating"})
        assert r.status_code == 200  # re-open

    def test_events_timeline_and_report(self, client, analyst_headers, worker):
        aid = _make_alert(client, analyst_headers, worker)["id"]
        ev = client.get(f"/api/v1/alerts/{aid}/events", headers=analyst_headers).get_json()
        assert len(ev["items"]) == 10
        ts = [e["timestamp"] for e in ev["items"]]
        assert ts == sorted(ts)
        md = client.get(f"/api/v1/alerts/{aid}/report?format=markdown", headers=analyst_headers)
        text = md.data.decode()
        assert md.status_code == 200 and md.mimetype == "text/markdown"
        assert "# Báo cáo sự cố — SSH Brute Force" in text and "203.0.113.50" in text and "T1110.001" in text
        assert "Khuyến nghị xử lý" in text
        js = client.get(f"/api/v1/alerts/{aid}/report?format=json", headers=analyst_headers).get_json()
        assert js["iocs"]["source_ips"] == ["203.0.113.50"] and len(js["timeline"]) == 10
        assert client.get(f"/api/v1/alerts/{aid}/report?format=pdf", headers=analyst_headers).status_code == 400

    def test_not_found(self, client, analyst_headers):
        assert client.get("/api/v1/alerts/zzz", headers=analyst_headers).status_code == 404
        assert client.get("/api/v1/alerts/" + "a" * 24, headers=analyst_headers).status_code == 404


# ------------------------------------------------------------------ dashboard / stream / health
def test_dashboard_summary(client, analyst_headers, worker):
    _make_alert(client, analyst_headers, worker)
    r = client.get("/api/v1/dashboard/summary?range=24h", headers=analyst_headers)
    d = r.get_json()
    assert r.status_code == 200
    assert d["kpis"]["total_events"] >= 10 and d["kpis"]["open_alerts"] >= 1 and d["kpis"]["active_rules"] >= 15
    assert d["top_sources"][0]["source_ip"] == "203.0.113.50"
    assert any(t["tactic"] == "Credential Access" for t in d["mitre_tactics"])
    assert sum(b["total"] for b in d["timeline"]) >= 10
    assert client.get("/api/v1/dashboard/summary?range=99y", headers=analyst_headers).status_code == 400


def test_sse_stream_requires_ticket_and_delivers(client, analyst_headers, app):
    assert client.get("/api/v1/stream/alerts").status_code == 401
    # an access token must not be accepted as a stream ticket
    access = analyst_headers["Authorization"].split()[1]
    assert client.get(f"/api/v1/stream/alerts?ticket={access}").status_code == 401
    ticket = client.post("/api/v1/stream/ticket", headers=analyst_headers).get_json()["ticket"]

    from app.extensions import get_stream

    s = get_stream()
    s.publish(app.config["SIEM"].ALERT_STREAM, {"type": "alert.created", "alert": {"id": "x0"}})
    first = s.last_id(app.config["SIEM"].ALERT_STREAM)
    s.publish(app.config["SIEM"].ALERT_STREAM, {"type": "alert.created", "alert": {"id": "x1", "rule_name": "R"}})
    r = client.get(f"/api/v1/stream/alerts?ticket={ticket}&max_seconds=0.01", headers={"Last-Event-ID": first})
    body = r.data.decode()
    assert r.mimetype == "text/event-stream"
    assert "event: hello" in body and "event: alert.created" in body and '"x1"' in body and '"x0"' not in body


def test_health(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200 and r.get_json()["status"] == "ok"


def test_bundled_sample_logs_import(client, analyst_headers, worker):
    """The sample files shipped for the demo must parse cleanly and raise alerts."""
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent / "sample_logs"
    for name in ("auth.log", "eve.json"):
        r = client.post("/api/v1/logs/import-file", headers=analyst_headers, content_type="multipart/form-data",
                        data={"file": (io.BytesIO((root / name).read_bytes()), name), "year": "2026"})
        body = r.get_json()
        assert body["rejected"] == 0 and body["accepted"] > 0, body
    drain(worker)
    names = {a["rule_name"] for a in client.get("/api/v1/alerts?page_size=100", headers=analyst_headers)
             .get_json()["items"]}
    assert {"SSH Brute Force", "Password Spraying", "Account Takeover then Privilege Escalation",
            "SSH Lateral Movement", "New Local Account Created", "Port Scan Detected",
            "High Severity IDS Alert"} <= names, names


def test_sse_survives_redis_timeout(client, analyst_headers, app, monkeypatch):
    """Regression: a Redis read timeout during XREAD must not terminate the SSE response."""
    import redis as redis_lib

    from app.extensions import get_stream

    s = get_stream()
    real_tail = s.tail
    calls = {"n": 0}

    def flaky_tail(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise redis_lib.TimeoutError("Timeout reading from socket")
        return real_tail(*args, **kwargs)

    monkeypatch.setattr(s, "tail", flaky_tail)
    s.publish(app.config["SIEM"].ALERT_STREAM, {"type": "alert.created", "alert": {"id": "a0"}})
    first = s.last_id(app.config["SIEM"].ALERT_STREAM)
    s.publish(app.config["SIEM"].ALERT_STREAM, {"type": "alert.created", "alert": {"id": "after-timeout"}})
    ticket = client.post("/api/v1/stream/ticket", headers=analyst_headers).get_json()["ticket"]
    r = client.get(f"/api/v1/stream/alerts?ticket={ticket}&max_seconds=0.6", headers={"Last-Event-ID": first})
    body = r.data.decode()  # consuming the body drives the streaming generator
    assert r.status_code == 200
    assert calls["n"] >= 2 and '"after-timeout"' in body
