"""Overview dashboard aggregations (MongoDB aggregation pipelines)."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from app.engine.timeutil import utcnow
from app.models import Alert, CorrelationRule, LogEvent
from app.models.alert import OPEN_STATUSES

RANGES = {"1h": (timedelta(hours=1), 300), "6h": (timedelta(hours=6), 1800), "24h": (timedelta(hours=24), 3600),
          "7d": (timedelta(days=7), 6 * 3600)}
SEVERITIES = ["critical", "high", "medium", "low", "info"]


def _agg(model, pipeline: list[dict]) -> list[dict]:
    return list(model.objects.aggregate(pipeline))


def _floor(dt: datetime, step: int) -> datetime:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ts = int(dt.timestamp())
    return datetime.fromtimestamp(ts - ts % step, tz=timezone.utc)


def _timeline(since: datetime, step: int) -> list[dict[str, Any]]:
    buckets: dict[datetime, Counter] = defaultdict(Counter)
    try:
        rows = _agg(LogEvent, [
            {"$match": {"timestamp": {"$gte": since}}},
            {"$group": {"_id": {"t": {"$dateTrunc": {"date": "$timestamp", "unit": "second", "binSize": step}},
                                "s": "$severity"}, "n": {"$sum": 1}}},
        ])
        for r in rows:
            buckets[_floor(r["_id"]["t"], step)][r["_id"]["s"]] += r["n"]
    except Exception:  # mongomock / MongoDB < 5.0 fallback: bucket in Python
        for r in _agg(LogEvent, [{"$match": {"timestamp": {"$gte": since}}},
                                 {"$project": {"timestamp": 1, "severity": 1}}, {"$limit": 200_000}]):
            buckets[_floor(r["timestamp"], step)][r["severity"]] += 1
    start = _floor(since, step)
    end = utcnow()
    out = []
    t = start
    while t <= end:
        c = buckets.get(t, Counter())
        out.append({"t": t.isoformat(), "total": sum(c.values()), **{s: c.get(s, 0) for s in SEVERITIES}})
        t += timedelta(seconds=step)
    return out


def summary(range_key: str = "24h") -> dict[str, Any]:
    delta, step = RANGES.get(range_key, RANGES["24h"])
    now = utcnow()
    since = now - delta

    events_in_range = LogEvent.objects(timestamp__gte=since).count()
    sev_events = {r["_id"]: r["n"] for r in _agg(LogEvent, [
        {"$match": {"timestamp": {"$gte": since}}}, {"$group": {"_id": "$severity", "n": {"$sum": 1}}}])}
    sev_alerts = {r["_id"]: r["n"] for r in _agg(Alert, [
        {"$match": {"created_at": {"$gte": since}}}, {"$group": {"_id": "$severity", "n": {"$sum": 1}}}])}
    status_counts = {r["_id"]: r["n"] for r in _agg(Alert, [{"$group": {"_id": "$status", "n": {"$sum": 1}}}])}

    top_sources = _agg(LogEvent, [
        {"$match": {"timestamp": {"$gte": since}, "source_ip": {"$ne": None},
                    "severity": {"$ne": "info"}}},
        {"$group": {"_id": "$source_ip", "events": {"$sum": 1}, "last_seen": {"$max": "$timestamp"},
                    "event_types": {"$addToSet": "$event_type"}}},
        {"$sort": {"events": -1}}, {"$limit": 10},
    ])
    tactics = _agg(Alert, [
        {"$match": {"created_at": {"$gte": since}}}, {"$unwind": "$mitre_tactics"},
        {"$group": {"_id": "$mitre_tactics", "alerts": {"$sum": 1}, "techniques": {"$addToSet": "$mitre_techniques"}}},
        {"$sort": {"alerts": -1}},
    ])
    top_rules = _agg(Alert, [
        {"$match": {"created_at": {"$gte": since}}},
        {"$group": {"_id": "$rule_name", "alerts": {"$sum": 1}}}, {"$sort": {"alerts": -1}}, {"$limit": 8},
    ])
    by_source_type = {r["_id"]: r["n"] for r in _agg(LogEvent, [
        {"$match": {"timestamp": {"$gte": since}}}, {"$group": {"_id": "$source_type", "n": {"$sum": 1}}}])}

    open_alerts = sum(status_counts.get(s, 0) for s in OPEN_STATUSES)
    crit_high_open = Alert.objects(status__in=OPEN_STATUSES, severity__in=["critical", "high"]).count()
    recent = [a.to_dict() for a in Alert.objects.order_by("-created_at").limit(6)]

    # Mean time to acknowledge (first transition away from 'new'), a classic SOC KPI.
    mtta_samples = []
    for a in Alert.objects(created_at__gte=since, status__ne="new").only("created_at", "status_history").limit(500):
        first = next((h for h in a.status_history if h.from_status == "new"), None)
        if first and a.created_at:
            mtta_samples.append((_floor(first.at, 1) - _floor(a.created_at, 1)).total_seconds())

    return {
        "range": range_key,
        "generated_at": now.isoformat(),
        "kpis": {
            "total_events": LogEvent.objects.count(),
            "events_in_range": events_in_range,
            "open_alerts": open_alerts,
            "critical_high_open": crit_high_open,
            "active_rules": CorrelationRule.objects(enabled=True).count(),
            "total_rules": CorrelationRule.objects.count(),
            "alerts_in_range": sum(sev_alerts.values()),
            "mtta_seconds": round(sum(mtta_samples) / len(mtta_samples), 1) if mtta_samples else None,
        },
        "timeline": _timeline(since, step),
        "severity_breakdown": {
            "events": [{"severity": s, "count": sev_events.get(s, 0)} for s in SEVERITIES],
            "alerts": [{"severity": s, "count": sev_alerts.get(s, 0)} for s in SEVERITIES],
        },
        "alert_status": [{"status": s, "count": status_counts.get(s, 0)}
                         for s in ("new", "acknowledged", "investigating", "resolved", "false_positive")],
        "top_sources": [{"source_ip": r["_id"], "events": r["events"],
                         "last_seen": r["last_seen"].isoformat() if r.get("last_seen") else None,
                         "event_types": sorted(r.get("event_types") or [])[:6]} for r in top_sources],
        "mitre_tactics": [{"tactic": r["_id"], "alerts": r["alerts"],
                           "techniques": sorted({t for ts in r.get("techniques", []) for t in (ts or [])})}
                          for r in tactics],
        "top_rules": [{"rule_name": r["_id"], "alerts": r["alerts"]} for r in top_rules],
        "events_by_source_type": by_source_type,
        "recent_alerts": recent,
    }
