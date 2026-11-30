from __future__ import annotations

from bson import ObjectId
from flask import Blueprint, current_app, jsonify, request

from app.errors import APIError
from app.models import Alert, ScenarioRun
from app.security import current_user, require_auth
from app.services import scenarios as svc

from .common import paginated, pagination

bp = Blueprint("scenarios", __name__)


def _catalog() -> dict[str, svc.Scenario]:
    return svc.load_scenarios(current_app.config["SIEM"].SCENARIOS_DIR)


@bp.get("/scenarios")
@require_auth()
def list_scenarios():
    return jsonify({"items": [s.to_dict() for s in _catalog().values()]})


@bp.get("/scenarios/<scenario_id>")
@require_auth()
def get_scenario(scenario_id: str):
    sc = _catalog().get(scenario_id)
    if not sc:
        raise APIError(404, "not_found", "Không tìm thấy kịch bản")
    return jsonify(sc.to_dict(include_steps=True))


@bp.post("/scenarios/<scenario_id>/run")
@require_auth()
def run_scenario(scenario_id: str):
    sc = _catalog().get(scenario_id)
    if not sc:
        raise APIError(404, "not_found", "Không tìm thấy kịch bản")
    body = request.get_json(silent=True) or {}
    try:
        speed = float(body.get("speed", 1.0))
    except (TypeError, ValueError) as exc:
        raise APIError(400, "bad_request", "speed phải là số") from exc
    run = svc.start_run(sc, current_user().username, body.get("variables"), speed)
    return jsonify(run.to_dict()), 202


def _get_run(run_id: str) -> ScenarioRun:
    run = ScenarioRun.objects(id=run_id).first() if ObjectId.is_valid(run_id) else None
    if not run:
        raise APIError(404, "not_found", "Không tìm thấy lần chạy")
    return run


@bp.get("/scenarios/runs")
@require_auth()
def list_runs():
    page, size = pagination()
    return jsonify(paginated(ScenarioRun.objects.order_by("-started_at"), page, size))


@bp.get("/scenarios/runs/<run_id>")
@require_auth()
def get_run(run_id: str):
    run = _get_run(run_id)
    d = run.to_dict()
    # Alerts raised since the run started (live feedback for the simulator UI).
    alerts = Alert.objects(created_at__gte=run.started_at).order_by("created_at").limit(50)
    d["alerts"] = [{"id": str(a.id), "rule_name": a.rule_name, "severity": a.severity, "group_value": a.group_value,
                    "created_at": a.created_at.isoformat(), "mitre_techniques": a.mitre_techniques} for a in alerts]
    return jsonify(d)


@bp.post("/scenarios/runs/<run_id>/cancel")
@require_auth()
def cancel(run_id: str):
    run = _get_run(run_id)
    if run.status not in {"pending", "running"} or not svc.cancel_run(run_id):
        raise APIError(409, "not_running", "Lần chạy này không còn hoạt động")
    return jsonify({"cancelled": True})
