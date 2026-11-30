from __future__ import annotations

import structlog
from flask import Blueprint, jsonify, request
from mongoengine.errors import NotUniqueError

from app.engine.correlation import RuleSpec
from app.engine.timeutil import utcnow
from app.errors import APIError
from app.models import CorrelationRule
from app.schemas import RuleCreate, RuleTestRequest, RuleUpdate
from app.schemas.rules import validate_definition
from app.security import current_user, require_auth
from app.services.rules import bump_rules_version, dry_run, get_rule

from .common import parse_body

bp = Blueprint("rules", __name__)
log = structlog.get_logger(__name__)


@bp.get("/rules")
@require_auth()
def list_rules():
    qs = CorrelationRule.objects.order_by("name")
    if rt := request.args.get("rule_type"):
        qs = qs.filter(rule_type=rt)
    if (en := request.args.get("enabled")) is not None:
        qs = qs.filter(enabled=en.lower() in {"1", "true", "yes"})
    return jsonify({"items": [r.to_dict() for r in qs], "total": qs.count()})


@bp.get("/rules/<rule_id>")
@require_auth()
def get_one(rule_id: str):
    return jsonify(get_rule(rule_id).to_dict())


@bp.post("/rules")
@require_auth("admin")
def create_rule():
    body = parse_body(RuleCreate)
    rule = CorrelationRule(created_by=current_user().email, **body.model_dump())
    try:
        rule.save()
    except NotUniqueError as exc:
        raise APIError(409, "duplicate_name", "A rule with this name already exists") from exc
    bump_rules_version()
    log.info("rule.created", rule=rule.name, by=current_user().email)
    return jsonify(rule.to_dict()), 201


@bp.put("/rules/<rule_id>")
@bp.patch("/rules/<rule_id>")
@require_auth("admin")
def update_rule(rule_id: str):
    rule = get_rule(rule_id)
    body = parse_body(RuleUpdate)
    changes = body.model_dump(exclude_unset=True)
    if "definition" in changes:
        try:
            changes["definition"] = validate_definition(rule.rule_type, dict(changes["definition"]))
        except ValueError as exc:
            raise APIError(422, "validation_error", str(exc)) from exc
    merged = {**rule.to_dict(), **changes}
    try:
        RuleSpec.from_dict(merged)
    except ValueError as exc:
        raise APIError(422, "validation_error", str(exc)) from exc
    for k, v in changes.items():
        setattr(rule, k, v)
    rule.updated_at = utcnow()
    try:
        rule.save()
    except NotUniqueError as exc:
        raise APIError(409, "duplicate_name", "A rule with this name already exists") from exc
    bump_rules_version()
    return jsonify(rule.to_dict())


@bp.post("/rules/<rule_id>/toggle")
@require_auth("admin")
def toggle_rule(rule_id: str):
    rule = get_rule(rule_id)
    rule.enabled = not rule.enabled
    rule.updated_at = utcnow()
    rule.save()
    bump_rules_version()
    return jsonify(rule.to_dict())


@bp.delete("/rules/<rule_id>")
@require_auth("admin")
def delete_rule(rule_id: str):
    rule = get_rule(rule_id)
    rule.delete()
    bump_rules_version()
    return "", 204


@bp.post("/rules/<rule_id>/test")
@require_auth()
def test_rule(rule_id: str):
    """Dry-run: replay stored events through this rule; never creates alerts."""
    body = RuleTestRequest.model_validate(request.get_json(silent=True) or {})
    if rule_id == "draft":
        if body.draft is None:
            raise APIError(400, "bad_request", "draft rule body required")
        spec = RuleSpec.from_dict({**body.draft.model_dump(), "id": "draft"})
    else:
        spec = RuleSpec.from_document(get_rule(rule_id))
    spec.enabled = True
    return jsonify(dry_run(spec, body.lookback_hours, body.max_events, body.ignore_cooldown))
