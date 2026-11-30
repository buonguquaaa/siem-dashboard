"""Attack Scenario Playbook Engine.

Loads YAML playbooks from `scenarios/`, renders templated log lines and feeds them
through the *real* ingestion pipeline (normalize -> Mongo -> Redis Stream), so the
correlation worker reacts exactly as it would to production traffic.

Template tokens inside any string of a step's `log`:
  {{var}}            scenario variable (see `variables:`)
  {{i}}              repeat index (0-based)
  {{syslog_ts}}      current time as syslog 'Mon dd HH:MM:SS' (UTC)
  {{iso_ts}}         current time ISO-8601
  {{rand:a-b}}       random integer in [a, b]
  {{choice:x,y,z}}   random choice
  {{hex:n}}          n random hex chars
  {{item}}           element of the step's `items:` list (cycled by repeat index)
"""
from __future__ import annotations

import copy
import os
import random
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import structlog
import yaml

from app.engine.timeutil import utcnow
from app.errors import APIError
from app.models import ScenarioRun

from .ingestion import ingest

log = structlog.get_logger(__name__)
_TOKEN = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")
_RUNS: dict[str, threading.Event] = {}  # run_id -> cancel flag
_RUN_LOCK = threading.Lock()
MAX_CONCURRENT_RUNS = 3


@dataclass
class Scenario:
    id: str
    name: str
    description: str
    mitre: list[dict[str, str]]
    variables: dict[str, Any]
    steps: list[dict[str, Any]]
    expected_rules: list[str] = field(default_factory=list)
    severity: str = "high"
    tags: list[str] = field(default_factory=list)

    @property
    def total_events(self) -> int:
        return sum(int(s.get("repeat", 1)) for s in self.steps)

    @property
    def estimated_seconds(self) -> float:
        return round(sum(float(s.get("delay_seconds", 0.5)) * int(s.get("repeat", 1)) for s in self.steps), 1)

    def to_dict(self, include_steps: bool = False) -> dict[str, Any]:
        d = {
            "id": self.id, "name": self.name, "description": self.description, "mitre": self.mitre,
            "variables": self.variables, "expected_rules": self.expected_rules, "severity": self.severity,
            "tags": self.tags, "total_events": self.total_events, "estimated_seconds": self.estimated_seconds,
            "steps_summary": [{"name": s.get("name"), "source_type": s.get("source_type"),
                               "repeat": int(s.get("repeat", 1)), "delay_seconds": s.get("delay_seconds", 0.5),
                               "technique": s.get("technique")} for s in self.steps],
        }
        if include_steps:
            d["steps"] = self.steps
        return d


def _validate(data: dict[str, Any], path: str) -> Scenario:
    for key in ("id", "name", "steps"):
        if key not in data:
            raise ValueError(f"{path}: missing '{key}'")
    steps = data["steps"]
    if not isinstance(steps, list) or not steps:
        raise ValueError(f"{path}: steps must be a non-empty list")
    for i, s in enumerate(steps):
        if "source_type" not in s or "log" not in s:
            raise ValueError(f"{path}: step {i} needs source_type and log")
        if not 1 <= int(s.get("repeat", 1)) <= 500:
            raise ValueError(f"{path}: step {i} repeat must be 1..500")
        if not 0 <= float(s.get("delay_seconds", 0.5)) <= 30:
            raise ValueError(f"{path}: step {i} delay_seconds must be 0..30")
    return Scenario(
        id=str(data["id"]), name=data["name"], description=data.get("description", ""),
        mitre=data.get("mitre", []), variables=data.get("variables", {}), steps=steps,
        expected_rules=data.get("expected_rules", []), severity=data.get("severity", "high"),
        tags=data.get("tags", []),
    )


def load_scenarios(directory: str) -> dict[str, Scenario]:
    out: dict[str, Scenario] = {}
    if not os.path.isdir(directory):
        return out
    for name in sorted(os.listdir(directory)):
        if not name.endswith((".yml", ".yaml")):
            continue
        path = os.path.join(directory, name)
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        sc = _validate(data, name)
        out[sc.id] = sc
    return out


def _resolve_variables(spec: dict[str, Any], overrides: dict[str, Any] | None) -> dict[str, Any]:
    """Variables may be literals or generators: {random_ip: "203.0.113.0/24"}."""
    out: dict[str, Any] = {}
    for k, v in (spec or {}).items():
        if isinstance(v, dict) and "random_ip" in v:
            prefix = str(v["random_ip"]).split("/")[0].rsplit(".", 1)[0]
            out[k] = f"{prefix}.{random.randint(2, 254)}"
        elif isinstance(v, dict) and "choice" in v:
            out[k] = random.choice(v["choice"])
        else:
            out[k] = v
    for k, v in (overrides or {}).items():
        if k in out and isinstance(v, (str, int, float)):
            out[k] = v
    return out


def render(value: Any, variables: dict[str, Any], i: int, item: Any = None) -> Any:
    if isinstance(value, dict):
        return {k: render(v, variables, i, item) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, variables, i, item) for v in value]
    if not isinstance(value, str):
        return value

    def sub(m: re.Match[str]) -> str:
        tok = m.group(1)
        now = utcnow()
        if tok == "i":
            return str(i)
        if tok == "item":
            return str(item if item is not None else "")
        if tok == "syslog_ts":
            return f"{now:%b} {now.day:>2} {now:%H:%M:%S}"
        if tok == "iso_ts":
            return now.isoformat()
        if tok.startswith("rand:"):
            a, b = tok[5:].split("-")
            return str(random.randint(int(a), int(b)))
        if tok.startswith("choice:"):
            return random.choice(tok[7:].split(","))
        if tok.startswith("hex:"):
            return secrets.token_hex(int(tok[4:]) // 2 + 1)[: int(tok[4:])]
        if tok in variables:
            return str(variables[tok])
        return m.group(0)

    rendered = _TOKEN.sub(sub, value)
    # Preserve numeric types for whole-token numeric values (e.g. dest_port: "{{rand:1-1024}}").
    if _TOKEN.fullmatch(value.strip()) and rendered.isdigit():
        return int(rendered)
    return rendered


def expand_events(sc: Scenario, variables: dict[str, Any]) -> list[tuple[str, str, Any, float]]:
    """Return [(step_name, source_type, log, delay)] — rendering happens lazily at send time for timestamps."""
    out = []
    for s in sc.steps:
        items = s.get("items") or [None]
        for i in range(int(s.get("repeat", 1))):
            out.append((s.get("name", "step"), s["source_type"], (s["log"], i, items[i % len(items)]),
                        float(s.get("delay_seconds", 0.5))))
    return out


def start_run(sc: Scenario, user: str, overrides: dict[str, Any] | None = None, speed: float = 1.0) -> ScenarioRun:
    with _RUN_LOCK:
        active = [rid for rid, ev in _RUNS.items() if not ev.is_set()]
        if len(active) >= MAX_CONCURRENT_RUNS:
            raise APIError(429, "too_many_runs", f"Chỉ chạy được tối đa {MAX_CONCURRENT_RUNS} kịch bản cùng lúc")
        variables = _resolve_variables(sc.variables, overrides)
        run = ScenarioRun(scenario_id=sc.id, scenario_name=sc.name, status="pending", total_events=sc.total_events,
                          variables=variables, started_by=user)
        run.save()
        cancel = threading.Event()
        _RUNS[str(run.id)] = cancel
    t = threading.Thread(target=_execute, args=(sc, str(run.id), variables, max(0.1, min(speed, 20.0)), cancel),
                         name=f"scenario-{sc.id}", daemon=True)
    t.start()
    return run


def cancel_run(run_id: str) -> bool:
    ev = _RUNS.get(run_id)
    if ev is None:
        return False
    ev.set()
    return True


def _execute(sc: Scenario, run_id: str, variables: dict[str, Any], speed: float, cancel: threading.Event) -> None:
    run = ScenarioRun.objects(id=run_id).first()
    if run is None:
        return
    run.update(set__status="running")
    sent = 0
    try:
        for step_name, source_type, (template, i, item), delay in expand_events(sc, variables):
            if cancel.is_set():
                ScenarioRun.objects(id=run_id).update_one(set__status="cancelled", set__finished_at=utcnow())
                log.info("scenario.cancelled", run_id=run_id)
                return
            raw = render(copy.deepcopy(template), variables, i, item)
            if isinstance(raw, dict):
                raw.setdefault("timestamp", utcnow().isoformat())
                raw.setdefault("tags", [])
                raw["tags"] = list(raw["tags"]) + ["simulation"]
            res = ingest([raw], source_type, ingest_source=f"scenario:{run_id}")
            sent += res.accepted
            if res.errors:
                log.warning("scenario.event_rejected", run_id=run_id, step=step_name, error=res.errors[0])
            ScenarioRun.objects(id=run_id).update_one(set__events_sent=sent, set__current_step=step_name)
            if delay:
                cancel.wait(delay / speed)
        ScenarioRun.objects(id=run_id).update_one(set__status="completed", set__finished_at=utcnow(),
                                                  set__current_step=None)
        log.info("scenario.completed", run_id=run_id, scenario=sc.id, events=sent)
    except Exception as exc:  # pragma: no cover - defensive
        log.exception("scenario.failed", run_id=run_id)
        ScenarioRun.objects(id=run_id).update_one(set__status="failed", set__error=str(exc)[:500],
                                                  set__finished_at=utcnow())
    finally:
        cancel.set()
        with _RUN_LOCK:
            _RUNS.pop(run_id, None)


def run_sync(sc: Scenario, variables: dict[str, Any] | None = None) -> int:
    """Synchronous, no-delay run (used by tests and the seed CLI)."""
    variables = _resolve_variables(sc.variables, variables)
    n = 0
    for _, source_type, (template, i, item), _ in expand_events(sc, variables):
        raw = render(copy.deepcopy(template), variables, i, item)
        if isinstance(raw, dict):
            raw.setdefault("timestamp", utcnow().isoformat())
        n += ingest([raw], source_type, ingest_source="scenario:sync").accepted
        time.sleep(0)
    return n
