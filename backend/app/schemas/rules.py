"""Validation for correlation rule payloads (shape depends on rule_type)."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app.engine.correlation import OPERATORS, RuleSpec

Severity = Literal["critical", "high", "medium", "low", "info"]
RuleType = Literal["threshold", "sequence", "aggregation"]
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$")


def _validate_condition(c: Any, path: str) -> None:
    if not isinstance(c, dict):
        raise ValueError(f"{path}: điều kiện phải là object")
    if "any" in c or "all" in c:
        key = "any" if "any" in c else "all"
        if not isinstance(c[key], list) or not c[key]:
            raise ValueError(f"{path}.{key}: phải là danh sách không rỗng")
        for i, sub in enumerate(c[key]):
            _validate_condition(sub, f"{path}.{key}[{i}]")
        return
    field = c.get("field")
    if not isinstance(field, str) or not _FIELD_RE.match(field):
        raise ValueError(f"{path}.field: tên trường không hợp lệ {field!r}")
    op = c.get("op", "eq")
    if op not in OPERATORS:
        raise ValueError(f"{path}.op: toán tử không hỗ trợ {op!r}")
    value = c.get("value")
    if op not in {"exists", "not_exists"} and value is None:
        raise ValueError(f"{path}.value: toán tử {op} cần giá trị")
    if op in {"in", "not_in"} and not isinstance(value, list):
        raise ValueError(f"{path}.value: toán tử {op} cần một danh sách")
    if op == "regex":
        if len(str(value)) > 500:
            raise ValueError(f"{path}.value: regex quá dài")
        try:
            re.compile(str(value))
        except re.error as exc:
            raise ValueError(f"{path}.value: regex sai cú pháp ({exc})") from exc
    if op in {"in_cidr", "not_in_cidr"}:
        for cidr in value if isinstance(value, list) else [value]:
            try:
                ipaddress.ip_network(str(cidr), strict=False)
            except ValueError as exc:
                raise ValueError(f"{path}.value: CIDR không hợp lệ {cidr!r}") from exc


def validate_definition(rule_type: str, d: dict[str, Any]) -> dict[str, Any]:
    for i, c in enumerate(d.get("conditions") or []):
        _validate_condition(c, f"definition.conditions[{i}]")
    if rule_type == "threshold":
        if not isinstance(d.get("count"), int) or not 1 <= d["count"] <= 100_000:
            raise ValueError("definition.count phải là số nguyên từ 1 đến 100000")
    elif rule_type == "aggregation":
        tf = d.get("target_field")
        if not isinstance(tf, str) or not _FIELD_RE.match(tf):
            raise ValueError("Thiếu definition.target_field (trường cần đếm giá trị khác nhau)")
        if not isinstance(d.get("threshold"), int) or not 1 <= d["threshold"] <= 100_000:
            raise ValueError("definition.threshold phải là số nguyên từ 1 đến 100000")
    elif rule_type == "sequence":
        steps = d.get("steps")
        if not isinstance(steps, list) or not 2 <= len(steps) <= 10:
            raise ValueError("Rule chuỗi (sequence) cần từ 2 đến 10 bước")
        for i, s in enumerate(steps):
            if not isinstance(s, dict) or not s.get("conditions"):
                raise ValueError(f"Bước {i + 1} cần ít nhất một điều kiện")
            for j, c in enumerate(s["conditions"]):
                _validate_condition(c, f"definition.steps[{i}].conditions[{j}]")
            mc = s.get("min_count", 1)
            if not isinstance(mc, int) or not 1 <= mc <= 10_000:
                raise ValueError(f"Bước {i + 1}: min_count phải từ 1 đến 10000")
    if rule_type != "sequence" and not d.get("conditions"):
        # Not an error, but a rule without filters matches everything — require an explicit empty list.
        d.setdefault("conditions", [])
    return d


class _RuleBase(BaseModel):
    description: str = Field(default="", max_length=2000)
    severity: Severity = "medium"
    enabled: bool = True
    group_by: list[str] = Field(default_factory=lambda: ["source_ip"], min_length=1, max_length=4)
    window_seconds: int = Field(default=300, ge=1, le=7 * 86400)
    cooldown_seconds: int = Field(default=300, ge=0, le=7 * 86400)
    mitre_tactics: list[str] = Field(default_factory=list, max_length=14)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=30)

    @field_validator("group_by")
    @classmethod
    def _fields(cls, v: list[str]) -> list[str]:
        for f in v:
            if not _FIELD_RE.match(f):
                raise ValueError(f"tên trường không hợp lệ {f!r}")
        return v

    @field_validator("mitre_techniques")
    @classmethod
    def _techniques(cls, v: list[str]) -> list[str]:
        for t in v:
            if not re.match(r"^T\d{4}(\.\d{3})?$", t):
                raise ValueError(f"Mã kỹ thuật MITRE không hợp lệ {t!r} (dạng T1234 hoặc T1234.001)")
        return v


class RuleCreate(_RuleBase):
    name: str = Field(min_length=3, max_length=120)
    rule_type: RuleType
    definition: dict[str, Any]

    @model_validator(mode="after")
    def _check(self) -> "RuleCreate":
        self.definition = validate_definition(self.rule_type, dict(self.definition))
        RuleSpec.from_dict({**self.model_dump(), "id": "validation"})  # engine-level sanity
        return self


class RuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    severity: Severity | None = None
    enabled: bool | None = None
    group_by: list[str] | None = Field(default=None, min_length=1, max_length=4)
    window_seconds: int | None = Field(default=None, ge=1, le=7 * 86400)
    cooldown_seconds: int | None = Field(default=None, ge=0, le=7 * 86400)
    mitre_tactics: list[str] | None = None
    mitre_techniques: list[str] | None = None
    definition: dict[str, Any] | None = None

    @field_validator("group_by")
    @classmethod
    def _fields(cls, v: list[str] | None) -> list[str] | None:
        return _RuleBase._fields(v) if v is not None else v


class RuleTestRequest(BaseModel):
    lookback_hours: float = Field(default=24, gt=0, le=24 * 30)
    max_events: int = Field(default=50_000, ge=1, le=200_000)
    ignore_cooldown: bool = False
    # Optional unsaved rule body to test a draft from the editor before saving it.
    draft: RuleCreate | None = None
