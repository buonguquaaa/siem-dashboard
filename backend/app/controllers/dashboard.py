from flask import Blueprint, jsonify, request

from app.errors import APIError
from app.security import require_auth
from app.services.dashboard import RANGES, summary

bp = Blueprint("dashboard", __name__)


@bp.get("/dashboard/summary")
@require_auth()
def dashboard_summary():
    rng = request.args.get("range", "24h")
    if rng not in RANGES:
        raise APIError(400, "bad_request", f"Khoảng thời gian phải là một trong {list(RANGES)}")
    return jsonify(summary(rng))
