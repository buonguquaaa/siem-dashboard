from __future__ import annotations

import mongoengine as me

from .user import utcnow

SEVERITIES = ("critical", "high", "medium", "low", "info")
SOURCE_TYPES = ("firewall", "ids", "auth", "endpoint", "dns", "proxy", "generic")


class LogEvent(me.Document):
    """A normalized security event. Common fields are top-level (indexed);
    source-specific details live in `normalized`, the original payload in `raw`."""

    timestamp = me.DateTimeField(required=True)
    ingested_at = me.DateTimeField(default=utcnow)
    source_type = me.StringField(required=True, choices=SOURCE_TYPES)
    source_ip = me.StringField()
    dest_ip = me.StringField()
    source_port = me.IntField()
    dest_port = me.IntField()
    protocol = me.StringField()
    hostname = me.StringField()
    username = me.StringField()
    event_type = me.StringField(required=True)
    action = me.StringField()
    severity = me.StringField(choices=SEVERITIES, default="info")
    mitre_tactic = me.StringField()
    mitre_technique = me.StringField()
    raw_message = me.StringField()
    normalized = me.DictField()
    raw = me.DynamicField()
    tags = me.ListField(me.StringField())
    ingest_source = me.StringField(default="api")  # api | file:<name> | scenario:<run_id> | internal

    meta = {
        "collection": "log_events",
        "ordering": ["-timestamp"],
        "indexes": [
            "-timestamp",
            ("source_type", "-timestamp"),
            ("severity", "-timestamp"),
            ("source_ip", "-timestamp"),
            "username",
            "event_type",
        ],
    }

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "ingested_at": self.ingested_at.isoformat() if self.ingested_at else None,
            "source_type": self.source_type,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "source_port": self.source_port,
            "dest_port": self.dest_port,
            "protocol": self.protocol,
            "hostname": self.hostname,
            "username": self.username,
            "event_type": self.event_type,
            "action": self.action,
            "severity": self.severity,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "raw_message": self.raw_message,
            "normalized": self.normalized or {},
            "tags": list(self.tags or []),
            "ingest_source": self.ingest_source,
        }
