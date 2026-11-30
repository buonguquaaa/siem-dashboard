from __future__ import annotations

import mongoengine as me

from .user import utcnow

RUN_STATUSES = ("pending", "running", "completed", "failed", "cancelled")


class ScenarioRun(me.Document):
    scenario_id = me.StringField(required=True)
    scenario_name = me.StringField()
    status = me.StringField(choices=RUN_STATUSES, default="pending")
    total_events = me.IntField(default=0)
    events_sent = me.IntField(default=0)
    current_step = me.StringField()
    variables = me.DictField()
    error = me.StringField()
    started_by = me.StringField()
    started_at = me.DateTimeField(default=utcnow)
    finished_at = me.DateTimeField()

    meta = {"collection": "scenario_runs", "ordering": ["-started_at"]}

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "scenario_id": self.scenario_id,
            "scenario_name": self.scenario_name,
            "status": self.status,
            "total_events": self.total_events,
            "events_sent": self.events_sent,
            "progress": round(self.events_sent / self.total_events, 3) if self.total_events else 0,
            "current_step": self.current_step,
            "variables": self.variables or {},
            "error": self.error,
            "started_by": self.started_by,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
        }
