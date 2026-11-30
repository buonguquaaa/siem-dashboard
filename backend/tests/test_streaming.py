from __future__ import annotations

import fakeredis

from app.engine.streaming import EventStream


def make():
    return EventStream(fakeredis.FakeRedis(), maxlen=1000)


def test_publish_and_consume_with_ack():
    s = make()
    s.ensure_group("st", "g")
    s.ensure_group("st", "g")  # idempotent (BUSYGROUP swallowed)
    s.publish("st", {"a": 1, "nested": {"b": [1, 2]}})
    s.publish_many("st", [{"i": i} for i in range(3)])
    msgs = s.read_group("st", "g", "c1", block_ms=10)
    assert len(msgs) == 4
    assert msgs[0].data == {"a": 1, "nested": {"b": [1, 2]}}
    assert s.ack("st", "g", *[m.id for m in msgs]) == 4
    assert s.read_group("st", "g", "c1", block_ms=10) == []


def test_unacked_messages_can_be_reclaimed():
    s = make()
    s.ensure_group("st", "g")
    s.publish("st", {"x": 1})
    first = s.read_group("st", "g", "crashed", block_ms=10)
    assert len(first) == 1
    reclaimed = s.claim_stale("st", "g", "c2", min_idle_ms=0)
    assert [m.data for m in reclaimed] == [{"x": 1}]


def test_tail_from_last_id():
    s = make()
    s.publish("alerts", {"n": 1})
    last = s.last_id("alerts")
    s.publish("alerts", {"n": 2})
    msgs = s.tail("alerts", last_id=last, block_ms=10)
    assert [m.data["n"] for m in msgs] == [2]
    assert s.info("alerts")["length"] == 2
