from __future__ import annotations

import json
import re

from flask import Blueprint, Response, jsonify, request
from mongoengine.queryset.visitor import Q

from app.errors import APIError
from app.models import Alert
from app.models.alert import OPEN_STATUSES, TRANSITIONS
from app.schemas import AlertAssign, AlertNoteCreate, AlertStatusUpdate
from app.security import current_user, require_auth
from app.services import alerts as svc
from app.services.report import build_report, render_markdown

from .common import csv_arg, paginated, pagination, parse_body

bp = Blueprint("alerts", __name__)


def _actor() -> str:
    return current_user().username


@bp.get("/alerts")
@require_auth()
def list_alerts():
    page, size = pagination()
    q = Q()
    statuses = csv_arg("status")
    if statuses == ["open"]:
        statuses = list(OPEN_STATUSES)
    if statuses:
        q &= Q(status__in=statuses)
    if sev := csv_arg("severity"):
        q &= Q(severity__in=sev)
    if rid := request.args.get("rule_id"):
        q &= Q(rule_id=rid)
    if kw := request.args.get("q", "").strip()[:200]:
        rx = re.compile(re.escape(kw), re.IGNORECASE)
        q &= Q(rule_name=rx) | Q(group_value=rx) | Q(summary=rx)
    qs = Alert.objects(q).order_by("-created_at")
    return jsonify(paginated(qs, page, size))


@bp.get("/alerts/<alert_id>")
@require_auth()
def get_alert(alert_id: str):
    alert = svc.get_alert(alert_id)
    d = alert.to_dict()
    d["allowed_transitions"] = list(TRANSITIONS.get(alert.status, ()))
    return jsonify(d)


@bp.get("/alerts/<alert_id>/events")
@require_auth()
def alert_events(alert_id: str):
    alert = svc.get_alert(alert_id)
    return jsonify({"items": svc.matched_events(alert), "total": len(alert.matched_event_ids)})


@bp.post("/alerts/<alert_id>/status")
@bp.patch("/alerts/<alert_id>/status")
@require_auth()
def update_status(alert_id: str):
    body = parse_body(AlertStatusUpdate)
    alert = svc.transition(svc.get_alert(alert_id), body.status, _actor(), body.note)
    d = alert.to_dict()
    d["allowed_transitions"] = list(TRANSITIONS.get(alert.status, ()))
    return jsonify(d)


@bp.post("/alerts/<alert_id>/notes")
@require_auth()
def add_note(alert_id: str):
    body = parse_body(AlertNoteCreate)
    alert = svc.add_note(svc.get_alert(alert_id), _actor(), body.text)
    return jsonify(alert.to_dict()), 201


@bp.post("/alerts/<alert_id>/assign")
@require_auth()
def assign(alert_id: str):
    body = parse_body(AlertAssign)
    alert = svc.get_alert(alert_id)
    alert.assignee = body.assignee or None
    alert.save()
    svc.publish_alert_event("alert.updated", alert)
    return jsonify(alert.to_dict())


@bp.get("/alerts/<alert_id>/report")
@require_auth()
def export_report(alert_id: str):
    fmt = request.args.get("format", "markdown").lower()
    alert = svc.get_alert(alert_id)
    report = build_report(alert)
    fname = f"incident-{alert_id}"
    if fmt == "json":
        return Response(json.dumps(report, indent=2, default=str), mimetype="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{fname}.json"'})
    if fmt in {"md", "markdown"}:
        return Response(render_markdown(report), mimetype="text/markdown; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{fname}.md"'})
    raise APIError(400, "bad_request", "Định dạng phải là markdown hoặc json")
