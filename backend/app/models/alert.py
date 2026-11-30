from __future__ import annotations

import mongoengine as me

from .log_event import SEVERITIES
from .user import utcnow

ALERT_STATUSES = ("new", "acknowledged", "investigating", "resolved", "false_positive")

# Allowed triage transitions (SOC workflow). Closed alerts may be re-opened to investigating.
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("acknowledged", "investigating", "false_positive"),
    "acknowledged": ("investigating", "resolved", "false_positive"),
    "investigating": ("resolved", "false_positive"),
    "resolved": ("investigating",),
    "false_positive": ("investigating",),
}
OPEN_STATUSES = ("new", "acknowledged", "investigating")


class AnalystNote(me.EmbeddedDocument):
    author = me.StringField(required=True)
    text = me.StringField(required=True, max_length=5000)
    created_at = me.DateTimeField(default=utcnow)

    def to_dict(self) -> dict:
        return {"author": self.author, "text": self.text, "created_at": self.created_at.isoformat()}


class StatusChange(me.EmbeddedDocument):
    from_status = me.StringField()
    to_status = me.StringField(required=True)
    actor = me.StringField(required=True)
    at = me.DateTimeField(default=utcnow)

    def to_dict(self) -> dict:
        return {"from": self.from_status, "to": self.to_status, "actor": self.actor, "at": self.at.isoformat()}


class Alert(me.Document):
    rule_id = me.StringField(required=True)
    rule_name = me.StringField(required=True)
    rule_type = me.StringField()
    severity = me.StringField(choices=SEVERITIES, required=True)
    status = me.StringField(choices=ALERT_STATUSES, default="new")
    mitre_tactics = me.ListField(me.StringField())
    mitre_techniques = me.ListField(me.StringField())
    group_by = me.ListField(me.StringField())
    group_value = me.StringField()
    matched_event_ids = me.ListField(me.StringField())
    event_count = me.IntField(default=0)
    summary = me.StringField()
    first_event_at = me.DateTimeField()
    last_event_at = me.DateTimeField()
    assignee = me.StringField()
    analyst_notes = me.EmbeddedDocumentListField(AnalystNote)
    status_history = me.EmbeddedDocumentListField(StatusChange)
    created_at = me.DateTimeField(default=utcnow)
    updated_at = me.DateTimeField(default=utcnow)

    meta = {
        "collection": "alerts",
        "ordering": ["-created_at"],
        "indexes": ["-created_at", ("status", "-created_at"), ("severity", "-created_at"), "rule_id"],
    }

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "rule_type": self.rule_type,
            "severity": self.severity,
            "status": self.status,
            "mitre_tactics": list(self.mitre_tactics or []),
            "mitre_techniques": list(self.mitre_techniques or []),
            "group_by": list(self.group_by or []),
            "group_value": self.group_value,
            "matched_event_ids": list(self.matched_event_ids or []),
            "event_count": self.event_count,
            "summary": self.summary,
            "first_event_at": self.first_event_at.isoformat() if self.first_event_at else None,
            "last_event_at": self.last_event_at.isoformat() if self.last_event_at else None,
            "assignee": self.assignee,
            "analyst_notes": [n.to_dict() for n in self.analyst_notes],
            "status_history": [s.to_dict() for s in self.status_history],
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
