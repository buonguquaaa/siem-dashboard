"""End-to-end playbook tests: every YAML scenario must trigger its expected default rules
through the real pipeline (ingest -> Redis Stream -> worker -> CorrelationEngine -> Alert)."""
from __future__ import annotations

import time

import pytest

from app.models import Alert, ScenarioRun
from app.services import scenarios as svc
from tests.conftest import drain

SCENARIO_IDS = ["brute_force_lateral", "dns_tunneling_exfil", "phishing_c2", "privilege_escalation"]


@pytest.fixture()
def catalog(app):
    return svc.load_scenarios(app.config["SIEM"].SCENARIOS_DIR)


def test_catalog_loads_all_playbooks(catalog):
    assert sorted(catalog) == sorted(SCENARIO_IDS)
    for sc in catalog.values():
        assert sc.mitre and sc.expected_rules and sc.total_events > 0
        assert all(m["technique"].startswith("T") for m in sc.mitre)


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_scenario_triggers_expected_rules(app, catalog, worker, scenario_id):
    sc = catalog[scenario_id]
    sent = svc.run_sync(sc)
    assert sent == sc.total_events, "every templated event must normalize successfully"
    drain(worker, rounds=50)
    fired = {a.rule_name for a in Alert.objects}
    missing = set(sc.expected_rules) - fired
    assert not missing, f"{scenario_id}: rules did not fire: {missing} (fired: {fired})"


def test_render_tokens():
    out = svc.render({"p": "{{rand:5-5}}", "s": "x{{i}}-{{item}}-{{v}}", "h": "{{hex:10}}", "n": [1, "{{v}}"]},
                     {"v": "V"}, 3, "it")
    assert out["p"] == 5 and out["s"] == "x3-it-V" and len(out["h"]) == 10 and out["n"] == [1, "V"]


def test_async_run_via_api(client, analyst_headers, worker):
    r = client.post("/api/v1/scenarios/privilege_escalation/run", headers=analyst_headers, json={"speed": 20})
    assert r.status_code == 202
    run_id = r.get_json()["id"]
    deadline = time.time() + 10
    while time.time() < deadline:
        if ScenarioRun.objects(id=run_id).first().status == "completed":
            break
        time.sleep(0.1)
    drain(worker)
    d = client.get(f"/api/v1/scenarios/runs/{run_id}", headers=analyst_headers).get_json()
    assert d["status"] == "completed" and d["events_sent"] == d["total_events"] and d["progress"] == 1
    assert {"Repeated sudo Failures", "New Local Account Created"} <= {a["rule_name"] for a in d["alerts"]}
    assert client.get("/api/v1/scenarios", headers=analyst_headers).get_json()["items"]
    assert client.get("/api/v1/scenarios/nope", headers=analyst_headers).status_code == 404
