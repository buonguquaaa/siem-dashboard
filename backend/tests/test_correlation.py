"""Correlation engine tests: threshold / sequence / aggregation, windows, cooldowns, conditions."""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

import pytest

from app.engine.correlation import (
    CorrelationEngine,
    RuleSpec,
    get_field,
    match_condition,
    simulate,
)

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
_counter = 0


def ev(offset_s: float = 0, **fields):
    global _counter
    _counter += 1
    base = {"id": f"e{_counter}", "timestamp": T0 + timedelta(seconds=offset_s), "normalized": {}}
    base.update(fields)
    return base


def threshold_rule(**kw):
    d = dict(id="r-th", name="SSH brute force", rule_type="threshold", group_by=["source_ip"],
             window_seconds=60, cooldown_seconds=300,
             definition={"conditions": [{"field": "event_type", "op": "eq", "value": "login_failure"}], "count": 5})
    d.update(kw)
    return RuleSpec.from_dict(d)


# ------------------------------------------------------------------ conditions
class TestConditions:
    E = {"event_type": "login_failure", "dest_port": 22, "username": "Admin", "source_ip": "10.0.0.5",
         "tags": ["dns_tunnel_suspect", "x"], "normalized": {"query": "abc.evil.com", "query_length": 90}}

    @pytest.mark.parametrize("cond,expected", [
        ({"field": "event_type", "op": "eq", "value": "login_failure"}, True),
        ({"field": "event_type", "op": "eq", "value": "LOGIN_FAILURE"}, True),  # case-insensitive
        ({"field": "dest_port", "op": "eq", "value": "22"}, True),
        ({"field": "event_type", "op": "ne", "value": "login_success"}, True),
        ({"field": "username", "op": "in", "value": ["root", "admin"]}, True),
        ({"field": "username", "op": "not_in", "value": ["root"]}, True),
        ({"field": "query", "op": "contains", "value": "evil"}, True),  # falls back to normalized.query
        ({"field": "normalized.query", "op": "regex", "value": r"^[a-z]+\.evil\.com$"}, True),
        ({"field": "query_length", "op": "gte", "value": 90}, True),
        ({"field": "query_length", "op": "gt", "value": 90}, False),
        ({"field": "tags", "op": "contains", "value": "dns_tunnel"}, True),
        ({"field": "tags", "op": "eq", "value": "x"}, True),
        ({"field": "tags", "op": "not_in", "value": ["x"]}, False),
        ({"field": "source_ip", "op": "in_cidr", "value": ["10.0.0.0/8"]}, True),
        ({"field": "source_ip", "op": "not_in_cidr", "value": "192.168.0.0/16"}, True),
        ({"field": "hostname", "op": "exists"}, False),
        ({"field": "hostname", "op": "not_exists"}, True),
        ({"field": "hostname", "op": "eq", "value": "x"}, False),  # missing field never equals
        ({"any": [{"field": "event_type", "value": "nope"}, {"field": "dest_port", "value": 22}]}, True),
        ({"all": [{"field": "event_type", "value": "login_failure"}, {"field": "dest_port", "value": 23}]}, False),
    ])
    def test_operators(self, cond, expected):
        assert match_condition(self.E, cond) is expected

    def test_get_field_missing(self):
        assert get_field({"a": {"b": 1}}, "a.b") == 1
        assert get_field({"a": {"b": 1}}, "a.c") is not None  # sentinel, not None


# ------------------------------------------------------------------ threshold
class TestThreshold:
    def test_fires_at_count_within_window(self):
        eng = CorrelationEngine([threshold_rule()])
        out = []
        for i in range(5):
            out += eng.process(ev(i * 5, event_type="login_failure", source_ip="1.2.3.4"))
        assert len(out) == 1
        a = out[0]
        assert a.group_value == "1.2.3.4"
        assert a.event_count == 5
        assert a.first_event_at == T0 and a.last_event_at == T0 + timedelta(seconds=20)

    def test_does_not_fire_below_count(self):
        eng = CorrelationEngine([threshold_rule()])
        out = eng.process_many(ev(i, event_type="login_failure", source_ip="1.2.3.4") for i in range(4))
        assert out == []

    def test_window_expiry(self):
        eng = CorrelationEngine([threshold_rule()])
        # 5 events spread over 100s with a 60s window -> never 5 inside one window
        out = eng.process_many(ev(i * 25, event_type="login_failure", source_ip="1.2.3.4") for i in range(5))
        assert out == []

    def test_groups_are_independent(self):
        eng = CorrelationEngine([threshold_rule()])
        out = []
        for i in range(4):
            out += eng.process(ev(i, event_type="login_failure", source_ip="1.1.1.1"))
            out += eng.process(ev(i, event_type="login_failure", source_ip="2.2.2.2"))
        assert out == []
        out += eng.process(ev(5, event_type="login_failure", source_ip="2.2.2.2"))
        assert [a.group_value for a in out] == ["2.2.2.2"]

    def test_non_matching_events_ignored(self):
        eng = CorrelationEngine([threshold_rule()])
        out = eng.process_many(ev(i, event_type="login_success", source_ip="1.2.3.4") for i in range(10))
        assert out == []

    def test_missing_group_field_ignored(self):
        eng = CorrelationEngine([threshold_rule()])
        out = eng.process_many(ev(i, event_type="login_failure") for i in range(10))
        assert out == []

    def test_cooldown_suppresses_then_allows(self):
        eng = CorrelationEngine([threshold_rule(cooldown_seconds=120)])
        fired = []
        for i in range(15):  # 3 bursts of 5 inside the cooldown
            fired += eng.process(ev(i, event_type="login_failure", source_ip="9.9.9.9"))
        assert len(fired) == 1
        assert eng.state.suppressed["r-th"] == 2
        # after cooldown, a new burst alerts again
        fired += eng.process_many(ev(200 + i, event_type="login_failure", source_ip="9.9.9.9") for i in range(5))
        assert len(fired) == 2

    def test_composite_group_by(self):
        eng = CorrelationEngine([threshold_rule(group_by=["source_ip", "username"], definition={
            "conditions": [{"field": "event_type", "value": "login_failure"}], "count": 3})])
        out = []
        for i in range(3):
            out += eng.process(ev(i, event_type="login_failure", source_ip="1.1.1.1", username=f"u{i}"))
        assert out == []
        out += eng.process_many(ev(10 + i, event_type="login_failure", source_ip="1.1.1.1", username="root")
                                for i in range(3))
        assert out[0].group_value == "1.1.1.1|root"

    def test_out_of_order_late_event(self):
        eng = CorrelationEngine([threshold_rule()])
        out = eng.process_many([ev(30, event_type="login_failure", source_ip="1.2.3.4") for _ in range(4)])
        out += eng.process(ev(10, event_type="login_failure", source_ip="1.2.3.4"))  # late but within window
        assert len(out) == 1


# ------------------------------------------------------------------ sequence
def seq_rule(**kw):
    d = dict(
        id="r-seq", name="Brute force -> success -> privesc", rule_type="sequence", group_by=["username"],
        window_seconds=600, cooldown_seconds=600,
        definition={"steps": [
            {"name": "failures", "conditions": [{"field": "event_type", "value": "login_failure"}], "min_count": 3},
            {"name": "success", "conditions": [{"field": "event_type", "value": "login_success"}]},
            {"name": "privesc", "conditions": [{"field": "event_type", "value": "privilege_escalation"}]},
        ]},
    )
    d.update(kw)
    return RuleSpec.from_dict(d)


class TestSequence:
    def test_full_sequence_fires(self):
        eng = CorrelationEngine([seq_rule()])
        events = [ev(i, event_type="login_failure", username="bob") for i in range(3)]
        events += [ev(10, event_type="login_success", username="bob"),
                   ev(20, event_type="privilege_escalation", username="bob")]
        out = eng.process_many(events)
        assert len(out) == 1
        a = out[0]
        assert a.event_count == 5
        assert [s["count"] for s in a.context["steps"]] == [3, 1, 1]
        assert a.matched_event_ids == [e["id"] for e in events]

    def test_wrong_order_does_not_fire(self):
        eng = CorrelationEngine([seq_rule()])
        events = [ev(0, event_type="privilege_escalation", username="bob"),
                  ev(1, event_type="login_success", username="bob")]
        events += [ev(2 + i, event_type="login_failure", username="bob") for i in range(3)]
        assert eng.process_many(events) == []

    def test_min_count_gates_next_step(self):
        eng = CorrelationEngine([seq_rule()])
        events = [ev(i, event_type="login_failure", username="bob") for i in range(2)]  # only 2 < 3
        events += [ev(10, event_type="login_success", username="bob"),
                   ev(20, event_type="privilege_escalation", username="bob")]
        assert eng.process_many(events) == []

    def test_sequence_must_complete_within_window(self):
        eng = CorrelationEngine([seq_rule(window_seconds=60)])
        events = [ev(i, event_type="login_failure", username="bob") for i in range(3)]
        events += [ev(30, event_type="login_success", username="bob"),
                   ev(120, event_type="privilege_escalation", username="bob")]
        assert eng.process_many(events) == []

    def test_sliding_start_keeps_recent_failures(self):
        eng = CorrelationEngine([seq_rule(window_seconds=60)])
        # failures trickle in for 3 minutes; only those in the last 60s count
        events = [ev(i * 20, event_type="login_failure", username="bob") for i in range(10)]  # t=0..180
        events += [ev(185, event_type="login_success", username="bob"),
                   ev(190, event_type="privilege_escalation", username="bob")]
        out = eng.process_many(events)
        assert len(out) == 1
        assert out[0].first_event_at >= T0 + timedelta(seconds=120)

    def test_different_users_do_not_mix(self):
        eng = CorrelationEngine([seq_rule()])
        events = [ev(i, event_type="login_failure", username="alice") for i in range(3)]
        events += [ev(10, event_type="login_success", username="bob"),
                   ev(20, event_type="privilege_escalation", username="bob")]
        assert eng.process_many(events) == []

    def test_unrelated_events_between_steps_are_ok(self):
        eng = CorrelationEngine([seq_rule()])
        events = [ev(i, event_type="login_failure", username="bob") for i in range(3)]
        events += [ev(5, event_type="session_opened", username="bob"),
                   ev(10, event_type="login_success", username="bob"),
                   ev(12, event_type="login_failure", username="bob"),  # retry noise after success
                   ev(20, event_type="privilege_escalation", username="bob")]
        assert len(eng.process_many(events)) == 1

    def test_requires_two_steps(self):
        with pytest.raises(ValueError):
            RuleSpec.from_dict({"name": "x", "rule_type": "sequence", "definition": {"steps": [{"conditions": []}]}})


# ------------------------------------------------------------------ aggregation
def agg_rule(**kw):
    d = dict(id="r-agg", name="Port scan", rule_type="aggregation", group_by=["source_ip"], window_seconds=60,
             cooldown_seconds=600, definition={
                 "conditions": [{"field": "source_type", "value": "firewall"}],
                 "target_field": "dest_port", "threshold": 15})
    d.update(kw)
    return RuleSpec.from_dict(d)


class TestAggregation:
    def test_port_scan_distinct_ports(self):
        eng = CorrelationEngine([agg_rule()])
        out = eng.process_many(ev(i, source_type="firewall", source_ip="6.6.6.6", dest_port=1000 + i)
                               for i in range(15))
        assert len(out) == 1
        assert out[0].context["distinct_count"] == 15

    def test_repeated_same_value_does_not_count(self):
        eng = CorrelationEngine([agg_rule()])
        out = eng.process_many(ev(i * 0.1, source_type="firewall", source_ip="6.6.6.6", dest_port=22)
                               for i in range(100))
        assert out == []

    def test_password_spraying_distinct_usernames(self):
        rule = agg_rule(id="r-spray", name="Password spraying", definition={
            "conditions": [{"field": "event_type", "op": "in", "value": ["login_failure", "invalid_user"]}],
            "target_field": "username", "threshold": 8})
        eng = CorrelationEngine([rule])
        out = eng.process_many(ev(i, event_type="login_failure", source_ip="5.5.5.5", username=f"user{i}")
                               for i in range(8))
        assert len(out) == 1 and out[0].group_value == "5.5.5.5"

    def test_window_applies(self):
        eng = CorrelationEngine([agg_rule(definition={
            "conditions": [], "target_field": "dest_port", "threshold": 5})])
        out = eng.process_many(ev(i * 30, source_ip="6.6.6.6", dest_port=i) for i in range(5))
        assert out == []

    def test_nested_target_field(self):
        rule = agg_rule(group_by=["source_ip", "normalized.base_domain"], definition={
            "conditions": [{"field": "event_type", "value": "dns_query"}],
            "target_field": "normalized.subdomain", "threshold": 3})
        eng = CorrelationEngine([rule])
        out = eng.process_many(
            ev(i, event_type="dns_query", source_ip="10.0.0.9",
               normalized={"base_domain": "evil.com", "subdomain": f"chunk{i}"}) for i in range(3))
        assert out[0].group_value == "10.0.0.9|evil.com"


# ------------------------------------------------------------------ engine-level
class TestEngine:
    def test_multiple_rules_same_event(self):
        eng = CorrelationEngine([threshold_rule(definition={
            "conditions": [{"field": "event_type", "value": "login_failure"}], "count": 2}),
            agg_rule(definition={"conditions": [{"field": "event_type", "value": "login_failure"}],
                                 "target_field": "username", "threshold": 2})])
        out = eng.process_many([ev(0, event_type="login_failure", source_ip="1.1.1.1", username="a"),
                                ev(1, event_type="login_failure", source_ip="1.1.1.1", username="b")])
        assert {a.rule.id for a in out} == {"r-th", "r-agg"}

    def test_reload_with_changed_definition_resets_state(self):
        eng = CorrelationEngine([threshold_rule()])
        eng.process_many(ev(i, event_type="login_failure", source_ip="1.1.1.1") for i in range(4))
        assert eng.state.windows
        eng.load_rules([threshold_rule(window_seconds=120)])
        assert not eng.state.windows

    def test_reload_same_definition_keeps_state(self):
        eng = CorrelationEngine([threshold_rule()])
        eng.process_many(ev(i, event_type="login_failure", source_ip="1.1.1.1") for i in range(4))
        eng.load_rules([threshold_rule(severity="critical")])  # severity does not affect matching
        assert len(eng.process(ev(5, event_type="login_failure", source_ip="1.1.1.1"))) == 1

    def test_disabled_rules_are_skipped(self):
        eng = CorrelationEngine([threshold_rule(enabled=False)])
        assert eng.rules == {}

    def test_broken_rule_does_not_break_others(self):
        bad = threshold_rule(id="bad", definition={
            "conditions": [{"field": "event_type", "op": "bogus", "value": 1}], "count": 1})
        good = threshold_rule(definition={"conditions": [{"field": "event_type", "value": "x"}], "count": 1})
        eng = CorrelationEngine([bad, good])
        out = eng.process(ev(0, event_type="x", source_ip="1.1.1.1"))
        assert [a.rule.id for a in out] == ["r-th"]

    def test_gc_removes_idle_keys(self):
        eng = CorrelationEngine([threshold_rule()])
        eng.process(ev(0, event_type="login_failure", source_ip="1.1.1.1"))
        removed = eng.state.gc(T0 + timedelta(hours=1), {"r-th": 60})
        assert removed == 1 and not eng.state.windows

    def test_thread_safety(self):
        rule = threshold_rule(cooldown_seconds=0, definition={
            "conditions": [{"field": "event_type", "value": "login_failure"}], "count": 10})
        eng = CorrelationEngine([rule])
        results = []
        lock = threading.Lock()

        def worker():
            local = []
            for _ in range(250):
                local += eng.process(ev(0, event_type="login_failure", source_ip="1.1.1.1"))
            with lock:
                results.extend(local)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        # 1000 events / 10 per alert, no cooldown -> exactly 100 alerts, no lost updates
        assert len(results) == 100
        assert sum(a.event_count for a in results) == 1000

    def test_iso_string_timestamps(self):
        eng = CorrelationEngine([threshold_rule()])
        out = eng.process_many({"id": str(i), "timestamp": f"2026-01-01T12:00:0{i}+00:00",
                                "event_type": "login_failure", "source_ip": "1.1.1.1"} for i in range(5))
        assert len(out) == 1


def test_simulate_dry_run_counts():
    events = [ev(i, event_type="login_failure", source_ip="1.2.3.4") for i in range(12)]
    res = simulate(threshold_rule(), events)
    assert res["events_scanned"] == 12
    assert res["events_matching_filters"] == 12
    assert res["would_fire"] == 1
    assert res["suppressed_by_cooldown"] == 1  # second burst of 5 suppressed
    res2 = simulate(threshold_rule(), events, ignore_cooldown=True)
    assert res2["would_fire"] == 2
