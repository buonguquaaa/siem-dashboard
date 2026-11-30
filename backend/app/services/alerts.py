"""Alert lifecycle: creation from correlation hits, triage transitions, notes, live notifications."""
from __future__ import annotations

from typing import Any

import structlog
from bson import ObjectId
from bson.errors import InvalidId

from app.engine.correlation import AlertCandidate
from app.engine.timeutil import utcnow
from app.errors import APIError
from app.extensions import ext, get_stream
from app.models import Alert, AnalystNote, CorrelationRule, LogEvent, StatusChange
from app.models.alert import TRANSITIONS

log = structlog.get_logger(__name__)


def publish_alert_event(kind: str, alert: Alert) -> None:
    """Push an alert lifecycle event to `alerts_stream` (consumed by SSE clients)."""
    try:
        get_stream().publish(ext.config.ALERT_STREAM, {"type": kind, "alert": alert.to_dict()})
    except Exception:  # notification failure must not break the write path
        log.exception("alerts.publish_failed", alert_id=str(alert.id))


def create_from_candidate(c: AlertCandidate) -> Alert:
    alert = Alert(
        rule_id=c.rule.id, rule_name=c.rule.name, rule_type=c.rule.rule_type, severity=c.rule.severity,
        mitre_tactics=list(c.rule.mitre_tactics), mitre_techniques=list(c.rule.mitre_techniques),
        group_by=list(c.rule.group_by), group_value=c.group_value, matched_event_ids=c.matched_event_ids,
        event_count=c.event_count, summary=c.summary, first_event_at=c.first_event_at, last_event_at=c.last_event_at,
        status_history=[StatusChange(from_status=None, to_status="new", actor="correlation-engine")],
    )
    alert.save()
    try:
        CorrelationRule.objects(id=c.rule.id).update_one(inc__trigger_count=1, set__last_triggered_at=utcnow())
    except Exception:  # rule id may not be an ObjectId in tests
        pass
    log.info("alert.created", alert_id=str(alert.id), rule=c.rule.name, group=c.group_value,
             severity=alert.severity, events=alert.event_count)
    publish_alert_event("alert.created", alert)
    return alert


def get_alert(alert_id: str) -> Alert:
    try:
        ObjectId(alert_id)
    except (InvalidId, TypeError) as exc:
        raise APIError(404, "not_found", "Không tìm thấy cảnh báo") from exc
    alert = Alert.objects(id=alert_id).first()
    if not alert:
        raise APIError(404, "not_found", "Không tìm thấy cảnh báo")
    return alert


def transition(alert: Alert, new_status: str, actor: str, note: str | None = None) -> Alert:
    if new_status == alert.status:
        raise APIError(409, "invalid_transition", f"Cảnh báo đã ở trạng thái '{new_status}'")
    allowed = TRANSITIONS.get(alert.status, ())
    if new_status not in allowed:
        raise APIError(409, "invalid_transition",
                       f"Không thể chuyển cảnh báo từ '{alert.status}' sang '{new_status}'",
                       {"allowed": list(allowed)})
    alert.status_history.append(StatusChange(from_status=alert.status, to_status=new_status, actor=actor))
    alert.status = new_status
    if note:
        alert.analyst_notes.append(AnalystNote(author=actor, text=note))
    if new_status in {"acknowledged", "investigating"} and not alert.assignee:
        alert.assignee = actor
    alert.updated_at = utcnow()
    alert.save()
    publish_alert_event("alert.updated", alert)
    return alert


def add_note(alert: Alert, author: str, text: str) -> Alert:
    alert.analyst_notes.append(AnalystNote(author=author, text=text))
    alert.updated_at = utcnow()
    alert.save()
    publish_alert_event("alert.updated", alert)
    return alert


def matched_events(alert: Alert, limit: int = 1000) -> list[dict[str, Any]]:
    ids = [i for i in alert.matched_event_ids[:limit] if ObjectId.is_valid(i)]
    events = LogEvent.objects(id__in=ids).order_by("timestamp")
    return [e.to_dict() for e in events]
