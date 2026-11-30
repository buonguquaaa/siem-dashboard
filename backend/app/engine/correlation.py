"""Correlation Engine — three rule types over a stream of normalized events.

* threshold   : >= `count` matching events per group within `window_seconds`
* sequence    : ordered steps (each with optional `min_count`) per group within `window_seconds`
* aggregation : >= `threshold` DISTINCT values of `target_field` per group within `window_seconds`

Design notes
------------
* **Event time, not wall-clock time.** Windows and cooldowns are evaluated against
  each event's own `timestamp`. That makes the engine deterministic (easy to test),
  lets it correlate imported historical files correctly, and powers rule dry-runs.
* **State is keyed by (rule_id, group_value)** and protected by a single RLock, so the
  engine can be fed from several consumer threads.
* **Cooldown** per (rule_id, group_value) suppresses alert storms; suppressed hits are
  counted so analysts still see the volume.
* Bounded memory: per-key deques are capped and idle keys are garbage-collected.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any, Iterable

import structlog

from .timeutil import parse_timestamp

log = structlog.get_logger(__name__)

MAX_EVENTS_PER_KEY = 5000
GC_EVERY = 1000
_MISSING = object()

# ============================================================================ conditions
OPERATORS = (
    "eq", "ne", "in", "not_in", "contains", "not_contains", "regex", "startswith", "endswith",
    "gt", "gte", "lt", "lte", "exists", "not_exists", "in_cidr", "not_in_cidr",
)


def get_field(event: dict[str, Any], path: str) -> Any:
    """Dotted-path lookup; unknown top-level names fall back to event['normalized']."""
    cur: Any = event
    parts = path.split(".")
    for i, part in enumerate(parts):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif i == 0 and isinstance(event.get("normalized"), dict) and part in event["normalized"]:
            cur = event["normalized"][part]
        else:
            return _MISSING
    return cur


@lru_cache(maxsize=512)
def _regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


@lru_cache(maxsize=512)
def _network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(cidr, strict=False)


def _norm(v: Any) -> Any:
    return v.lower() if isinstance(v, str) else v


def _in_cidr(value: Any, cidrs: Any) -> bool:
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    nets = cidrs if isinstance(cidrs, (list, tuple)) else [cidrs]
    return any(ip in _network(str(c)) for c in nets)


def _compare(actual: Any, op: str, expected: Any) -> bool:
    if op == "exists":
        return actual is not _MISSING and actual is not None
    if op == "not_exists":
        return actual is _MISSING or actual is None
    if actual is _MISSING or actual is None:
        return op in {"ne", "not_in", "not_contains", "not_in_cidr"}

    if isinstance(actual, list):  # list fields (e.g. tags): match if any element matches
        if op in {"ne", "not_in", "not_contains", "not_in_cidr"}:
            positive = {"ne": "eq", "not_in": "in", "not_contains": "contains", "not_in_cidr": "in_cidr"}[op]
            return not any(_compare(a, positive, expected) for a in actual)
        return any(_compare(a, op, expected) for a in actual)

    if op == "eq":
        return _norm(actual) == _norm(expected) or str(actual).lower() == str(expected).lower()
    if op == "ne":
        return not _compare(actual, "eq", expected)
    if op == "in":
        vals = expected if isinstance(expected, (list, tuple, set)) else [expected]
        return any(_compare(actual, "eq", v) for v in vals)
    if op == "not_in":
        return not _compare(actual, "in", expected)
    if op == "contains":
        return str(expected).lower() in str(actual).lower()
    if op == "not_contains":
        return str(expected).lower() not in str(actual).lower()
    if op == "regex":
        return _regex(str(expected)).search(str(actual)) is not None
    if op == "startswith":
        return str(actual).lower().startswith(str(expected).lower())
    if op == "endswith":
        return str(actual).lower().endswith(str(expected).lower())
    if op in {"gt", "gte", "lt", "lte"}:
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[op]
    if op == "in_cidr":
        return _in_cidr(actual, expected)
    if op == "not_in_cidr":
        return not _in_cidr(actual, expected)
    raise ValueError(f"Unknown operator {op!r}")


def match_condition(event: dict[str, Any], cond: dict[str, Any]) -> bool:
    if "any" in cond:
        return any(match_condition(event, c) for c in cond["any"])
    if "all" in cond:
        return all(match_condition(event, c) for c in cond["all"])
    return _compare(get_field(event, cond["field"]), cond.get("op", "eq"), cond.get("value"))


def match_all(event: dict[str, Any], conditions: Iterable[dict[str, Any]]) -> bool:
    return all(match_condition(event, c) for c in conditions)


# ============================================================================ rules
@dataclass(frozen=True)
class SequenceStep:
    name: str
    conditions: tuple[dict[str, Any], ...]
    min_count: int = 1


@dataclass
class RuleSpec:
    id: str
    name: str
    rule_type: str
    severity: str = "medium"
    group_by: tuple[str, ...] = ("source_ip",)
    window_seconds: int = 300
    cooldown_seconds: int = 300
    mitre_tactics: tuple[str, ...] = ()
    mitre_techniques: tuple[str, ...] = ()
    definition: dict[str, Any] = field(default_factory=dict)
    enabled: bool = True

    # derived
    conditions: tuple[dict[str, Any], ...] = ()
    count: int = 0
    target_field: str = ""
    distinct_threshold: int = 0
    steps: tuple[SequenceStep, ...] = ()

    def __post_init__(self) -> None:
        d = self.definition or {}
        self.group_by = tuple(self.group_by or ())
        if not self.group_by:
            raise ValueError("group_by must contain at least one field")
        self.conditions = tuple(d.get("conditions") or ())
        if self.rule_type == "threshold":
            self.count = int(d.get("count", 0))
            if self.count < 1:
                raise ValueError("threshold rule requires count >= 1")
        elif self.rule_type == "aggregation":
            self.target_field = d.get("target_field") or ""
            self.distinct_threshold = int(d.get("threshold", 0))
            if not self.target_field or self.distinct_threshold < 1:
                raise ValueError("aggregation rule requires target_field and threshold >= 1")
        elif self.rule_type == "sequence":
            steps = d.get("steps") or []
            if len(steps) < 2:
                raise ValueError("sequence rule requires at least 2 steps")
            self.steps = tuple(
                SequenceStep(name=s.get("name") or f"step_{i + 1}", conditions=tuple(s.get("conditions") or ()),
                             min_count=max(1, int(s.get("min_count", 1))))
                for i, s in enumerate(steps)
            )
        else:
            raise ValueError(f"Unknown rule_type {self.rule_type!r}")

    @property
    def version(self) -> str:
        """Hash of everything that affects matching; a change resets the rule's state."""
        body = json.dumps([self.rule_type, self.group_by, self.window_seconds, self.definition], sort_keys=True,
                          default=str)
        return hashlib.sha1(body.encode()).hexdigest()[:12]

    @classmethod
    def from_document(cls, doc: Any) -> "RuleSpec":
        return cls(
            id=str(doc.id), name=doc.name, rule_type=doc.rule_type, severity=doc.severity,
            group_by=tuple(doc.group_by or ("source_ip",)), window_seconds=doc.window_seconds,
            cooldown_seconds=doc.cooldown_seconds, mitre_tactics=tuple(doc.mitre_tactics or ()),
            mitre_techniques=tuple(doc.mitre_techniques or ()), definition=dict(doc.definition or {}),
            enabled=doc.enabled,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RuleSpec":
        return cls(
            id=str(d.get("id") or d.get("name")), name=d["name"], rule_type=d["rule_type"],
            severity=d.get("severity", "medium"), group_by=tuple(d.get("group_by") or ("source_ip",)),
            window_seconds=int(d.get("window_seconds", 300)), cooldown_seconds=int(d.get("cooldown_seconds", 300)),
            mitre_tactics=tuple(d.get("mitre_tactics") or ()), mitre_techniques=tuple(d.get("mitre_techniques") or ()),
            definition=dict(d.get("definition") or {}), enabled=d.get("enabled", True),
        )


@dataclass
class AlertCandidate:
    rule: RuleSpec
    group_value: str
    matched_event_ids: list[str]
    first_event_at: datetime
    last_event_at: datetime
    summary: str
    context: dict[str, Any] = field(default_factory=dict)

    @property
    def event_count(self) -> int:
        return len(self.matched_event_ids)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule.id, "rule_name": self.rule.name, "rule_type": self.rule.rule_type,
            "severity": self.rule.severity, "mitre_tactics": list(self.rule.mitre_tactics),
            "mitre_techniques": list(self.rule.mitre_techniques), "group_by": list(self.rule.group_by),
            "group_value": self.group_value, "matched_event_ids": self.matched_event_ids,
            "event_count": self.event_count, "first_event_at": self.first_event_at.isoformat(),
            "last_event_at": self.last_event_at.isoformat(), "summary": self.summary, "context": self.context,
        }


# ============================================================================ state
@dataclass
class _SeqProgress:
    step: int
    counts: list[int]
    events: list[tuple[datetime, str, int]]
    started_at: datetime


Key = tuple[str, str]


class CorrelationState:
    """Thread-safe sliding windows, sequence progress and cooldowns."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.windows: dict[Key, deque] = {}
        self.sequences: dict[Key, _SeqProgress] = {}
        self.cooldown_until: dict[Key, datetime] = {}
        self.suppressed: Counter[str] = Counter()
        self.fired: Counter[str] = Counter()

    def window(self, key: Key) -> deque:
        dq = self.windows.get(key)
        if dq is None:
            dq = self.windows[key] = deque(maxlen=MAX_EVENTS_PER_KEY)
        return dq

    def in_cooldown(self, key: Key, now: datetime) -> bool:
        until = self.cooldown_until.get(key)
        return until is not None and now < until

    def start_cooldown(self, key: Key, now: datetime, seconds: int) -> None:
        if seconds > 0:
            self.cooldown_until[key] = now + timedelta(seconds=seconds)

    def reset_rule(self, rule_id: str) -> None:
        with self.lock:
            for store in (self.windows, self.sequences, self.cooldown_until):
                for k in [k for k in store if k[0] == rule_id]:
                    del store[k]

    def gc(self, now: datetime, windows: dict[str, int]) -> int:
        """Drop idle keys. `windows` maps rule_id -> window_seconds."""
        removed = 0
        with self.lock:
            for key in list(self.windows):
                w = windows.get(key[0])
                dq = self.windows[key]
                if w is None or not dq or dq[-1][0] < now - timedelta(seconds=w):
                    del self.windows[key]
                    removed += 1
            for key in list(self.sequences):
                w = windows.get(key[0])
                if w is None or self.sequences[key].started_at < now - timedelta(seconds=w):
                    del self.sequences[key]
                    removed += 1
            for key in [k for k, until in self.cooldown_until.items() if until <= now]:
                del self.cooldown_until[key]
        return removed

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "active_windows": len(self.windows),
                "active_sequences": len(self.sequences),
                "cooldowns": len(self.cooldown_until),
                "fired": dict(self.fired),
                "suppressed": dict(self.suppressed),
            }


# ============================================================================ engine
class CorrelationEngine:
    def __init__(self, rules: Iterable[RuleSpec] = (), state: CorrelationState | None = None):
        self.state = state or CorrelationState()
        self.rules: dict[str, RuleSpec] = {}
        self._versions: dict[str, str] = {}
        self._processed = 0
        self._latest: datetime | None = None
        self.load_rules(rules)

    # ---------------------------------------------------------------- rule management
    def load_rules(self, rules: Iterable[RuleSpec]) -> None:
        new = {r.id: r for r in rules if r.enabled}
        with self.state.lock:
            for rid in set(self.rules) - set(new):
                self.state.reset_rule(rid)
            for rid, spec in new.items():
                if self._versions.get(rid) not in (None, spec.version):
                    self.state.reset_rule(rid)
            self.rules = new
            self._versions = {rid: spec.version for rid, spec in new.items()}

    # ---------------------------------------------------------------- processing
    def process(self, event: dict[str, Any]) -> list[AlertCandidate]:
        ts = parse_timestamp(event.get("timestamp"))
        eid = str(event.get("id") or event.get("_id") or "")
        out: list[AlertCandidate] = []
        with self.state.lock:
            for rule in self.rules.values():
                try:
                    cand = self._evaluate(rule, event, eid, ts)
                except Exception:  # a broken rule must never stop the pipeline
                    log.exception("correlation.rule_error", rule_id=rule.id, rule=rule.name)
                    continue
                if cand:
                    out.append(cand)
            self._processed += 1
            self._latest = max(self._latest, ts) if self._latest else ts
            if self._processed % GC_EVERY == 0:
                self.state.gc(self._latest, {r.id: r.window_seconds for r in self.rules.values()})
        return out

    def process_many(self, events: Iterable[dict[str, Any]]) -> list[AlertCandidate]:
        out: list[AlertCandidate] = []
        for ev in events:
            out.extend(self.process(ev))
        return out

    @staticmethod
    def group_value(rule: RuleSpec, event: dict[str, Any]) -> str | None:
        parts = []
        for f in rule.group_by:
            v = get_field(event, f)
            if v is _MISSING or v in (None, ""):
                return None
            parts.append(str(v))
        return "|".join(parts)

    def _evaluate(self, rule: RuleSpec, event: dict[str, Any], eid: str, ts: datetime) -> AlertCandidate | None:
        if rule.rule_type == "sequence":
            return self._eval_sequence(rule, event, eid, ts)
        if not match_all(event, rule.conditions):
            return None
        group = self.group_value(rule, event)
        if group is None:
            return None
        if rule.rule_type == "threshold":
            return self._eval_threshold(rule, group, eid, ts)
        return self._eval_aggregation(rule, group, event, eid, ts)

    def _prune(self, dq: deque, ts: datetime, window: int) -> None:
        cutoff = ts - timedelta(seconds=window)
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def _fire(self, rule: RuleSpec, key: Key, ts: datetime, **kw: Any) -> AlertCandidate | None:
        if self.state.in_cooldown(key, ts):
            self.state.suppressed[rule.id] += 1
            return None
        self.state.start_cooldown(key, ts, rule.cooldown_seconds)
        self.state.fired[rule.id] += 1
        return AlertCandidate(rule=rule, group_value=key[1], **kw)

    def _eval_threshold(self, rule: RuleSpec, group: str, eid: str, ts: datetime) -> AlertCandidate | None:
        key = (rule.id, group)
        dq = self.state.window(key)
        dq.append((ts, eid))
        self._prune(dq, ts, rule.window_seconds)
        if len(dq) < rule.count:
            return None
        items = list(dq)
        dq.clear()  # start counting afresh after a hit
        return self._fire(
            rule, key, ts, matched_event_ids=[e for _, e in items], first_event_at=items[0][0],
            last_event_at=items[-1][0],
            summary=f"{len(items)} sự kiện khớp cho {'+'.join(rule.group_by)}={group} "
                    f"trong {rule.window_seconds} giây (ngưỡng {rule.count})",
            context={"count": len(items), "threshold": rule.count},
        )

    def _eval_aggregation(self, rule: RuleSpec, group: str, event: dict[str, Any], eid: str,
                          ts: datetime) -> AlertCandidate | None:
        value = get_field(event, rule.target_field)
        if value is _MISSING or value in (None, ""):
            return None
        key = (rule.id, group)
        dq = self.state.window(key)
        dq.append((ts, eid, str(value)))
        self._prune(dq, ts, rule.window_seconds)
        distinct = {v for _, _, v in dq}
        if len(distinct) < rule.distinct_threshold:
            return None
        items = list(dq)
        dq.clear()
        values = sorted(distinct, key=lambda x: (len(x), x))
        return self._fire(
            rule, key, ts, matched_event_ids=[e for _, e, _ in items], first_event_at=items[0][0],
            last_event_at=items[-1][0],
            summary=f"{'+'.join(rule.group_by)}={group} có {len(distinct)} giá trị {rule.target_field} "
                    f"khác nhau trong {rule.window_seconds} giây (ngưỡng {rule.distinct_threshold})",
            context={"distinct_count": len(distinct), "target_field": rule.target_field,
                     "distinct_values": values[:100]},
        )

    def _eval_sequence(self, rule: RuleSpec, event: dict[str, Any], eid: str, ts: datetime) -> AlertCandidate | None:
        if not match_all(event, rule.conditions):
            return None
        matches = {i for i, step in enumerate(rule.steps) if match_all(event, step.conditions)}
        if not matches:
            return None
        group = self.group_value(rule, event)
        if group is None:
            return None
        key = (rule.id, group)
        window = timedelta(seconds=rule.window_seconds)
        st = self.state.sequences.get(key)
        if st and ts - st.started_at > window:
            kept = [e for e in st.events if e[0] >= ts - window] if st.step == 0 else []
            if kept:  # still collecting step-0 events: slide instead of resetting
                st.events, st.started_at, st.counts[0] = kept, kept[0][0], len(kept)
            else:
                st = None
                del self.state.sequences[key]

        if st is None:
            if 0 not in matches:
                return None
            st = self.state.sequences[key] = _SeqProgress(step=0, counts=[1], events=[(ts, eid, 0)], started_at=ts)
        else:
            cur = st.step
            nxt = cur + 1
            if nxt < len(rule.steps) and nxt in matches and st.counts[cur] >= rule.steps[cur].min_count:
                st.step = nxt
                st.counts.append(1)
                st.events.append((ts, eid, nxt))
            elif cur in matches:
                st.counts[cur] += 1
                st.events.append((ts, eid, cur))
                if cur == 0:  # slide the start of the sequence forward
                    cutoff = ts - window
                    st.events = [e for e in st.events if e[0] >= cutoff]
                    st.started_at = st.events[0][0]
                    st.counts[0] = len(st.events)
            else:
                return None
            if len(st.events) > MAX_EVENTS_PER_KEY:
                st.events = st.events[:1] + st.events[-(MAX_EVENTS_PER_KEY - 1):]

        last = len(rule.steps) - 1
        if st.step == last and st.counts[last] >= rule.steps[last].min_count:
            del self.state.sequences[key]
            path = " -> ".join(f"{s.name}({c})" for s, c in zip(rule.steps, st.counts))
            return self._fire(
                rule, key, ts, matched_event_ids=[e for _, e, _ in st.events], first_event_at=st.started_at,
                last_event_at=ts,
                summary=f"Hoàn tất chuỗi hành vi cho {'+'.join(rule.group_by)}={group}: {path} "
                        f"trong {int((ts - st.started_at).total_seconds())} giây",
                context={"steps": [{"name": s.name, "count": c} for s, c in zip(rule.steps, st.counts)]},
            )
        return None

    def stats(self) -> dict[str, Any]:
        snap = self.state.snapshot()
        snap.update(processed=self._processed, rules_loaded=len(self.rules))
        return snap


def simulate(rule: RuleSpec, events: Iterable[dict[str, Any]], ignore_cooldown: bool = False) -> dict[str, Any]:
    """Dry-run one rule against historical events (sorted oldest-first). No side effects."""
    spec = rule
    if ignore_cooldown:
        spec = RuleSpec.from_dict({**rule.__dict__, "cooldown_seconds": 0, "definition": rule.definition,
                                   "group_by": list(rule.group_by)})
    engine = CorrelationEngine([spec])
    scanned = 0
    matched = 0
    candidates: list[AlertCandidate] = []
    for ev in events:
        scanned += 1
        if spec.rule_type == "sequence":
            if any(match_all(ev, s.conditions) for s in spec.steps):
                matched += 1
        elif match_all(ev, spec.conditions):
            matched += 1
        candidates.extend(engine.process(ev))
    return {
        "events_scanned": scanned,
        "events_matching_filters": matched,
        "would_fire": len(candidates),
        "suppressed_by_cooldown": engine.state.suppressed.get(spec.id, 0),
        "alerts": [c.to_dict() for c in candidates[:100]],
    }
