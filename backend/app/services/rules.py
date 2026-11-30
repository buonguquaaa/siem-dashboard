"""Rule management helpers: hot-reload signalling and dry-run testing."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from bson import ObjectId

from app.engine.correlation import RuleSpec, simulate
from app.engine.timeutil import utcnow
from app.errors import APIError
from app.extensions import get_redis
from app.models import CorrelationRule, LogEvent

RULES_VERSION_KEY = "siem:rules_version"


def bump_rules_version() -> int:
    """Signal the correlation worker to reload rules (it polls this counter)."""
    return int(get_redis().incr(RULES_VERSION_KEY))


def current_rules_version() -> int:
    v = get_redis().get(RULES_VERSION_KEY)
    return int(v) if v else 0


def get_rule(rule_id: str) -> CorrelationRule:
    if not ObjectId.is_valid(rule_id):
        raise APIError(404, "not_found", "Không tìm thấy rule")
    rule = CorrelationRule.objects(id=rule_id).first()
    if not rule:
        raise APIError(404, "not_found", "Không tìm thấy rule")
    return rule


def load_enabled_specs() -> list[RuleSpec]:
    specs = []
    for doc in CorrelationRule.objects(enabled=True):
        try:
            specs.append(RuleSpec.from_document(doc))
        except ValueError:
            continue
    return specs


def dry_run(spec: RuleSpec, lookback_hours: float, max_events: int, ignore_cooldown: bool) -> dict[str, Any]:
    since = utcnow() - timedelta(hours=lookback_hours)
    qs = (LogEvent.objects(timestamp__gte=since).order_by("timestamp").limit(max_events)
          .exclude("raw").no_cache())
    events = (e.to_dict() for e in qs)
    result = simulate(spec, events, ignore_cooldown=ignore_cooldown)
    result.update(lookback_hours=lookback_hours, rule={"id": spec.id, "name": spec.name, "rule_type": spec.rule_type})
    return result
