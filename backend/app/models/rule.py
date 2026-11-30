from __future__ import annotations

import mongoengine as me

from .log_event import SEVERITIES
from .user import utcnow

RULE_TYPES = ("threshold", "sequence", "aggregation")


class CorrelationRule(me.Document):
    """Persisted correlation rule. `definition` holds the type-specific body
    (validated by app.schemas.rules before it is stored)."""

    name = me.StringField(required=True, unique=True, max_length=120)
    description = me.StringField(default="")
    rule_type = me.StringField(required=True, choices=RULE_TYPES)
    severity = me.StringField(choices=SEVERITIES, default="medium")
    enabled = me.BooleanField(default=True)
    group_by = me.ListField(me.StringField(), default=lambda: ["source_ip"])
    window_seconds = me.IntField(default=300, min_value=1)
    cooldown_seconds = me.IntField(default=300, min_value=0)
    mitre_tactics = me.ListField(me.StringField())
    mitre_techniques = me.ListField(me.StringField())
    definition = me.DictField(required=True)
    is_builtin = me.BooleanField(default=False)
    created_by = me.StringField()
    created_at = me.DateTimeField(default=utcnow)
    updated_at = me.DateTimeField(default=utcnow)
    trigger_count = me.IntField(default=0)
    last_triggered_at = me.DateTimeField()

    meta = {"collection": "correlation_rules", "indexes": ["enabled", "rule_type"]}

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "rule_type": self.rule_type,
            "severity": self.severity,
            "enabled": self.enabled,
            "group_by": list(self.group_by or []),
            "window_seconds": self.window_seconds,
            "cooldown_seconds": self.cooldown_seconds,
            "mitre_tactics": list(self.mitre_tactics or []),
            "mitre_techniques": list(self.mitre_techniques or []),
            "definition": self.definition,
            "is_builtin": self.is_builtin,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "trigger_count": self.trigger_count,
            "last_triggered_at": self.last_triggered_at.isoformat() if self.last_triggered_at else None,
        }

    def to_spec(self):
        from app.engine.correlation import RuleSpec

        return RuleSpec.from_document(self)
