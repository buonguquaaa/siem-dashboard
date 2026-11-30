from __future__ import annotations

from typing import Any, TypeVar

from flask import request
from pydantic import BaseModel

from app.errors import APIError

M = TypeVar("M", bound=BaseModel)


def parse_body(model: type[M]) -> M:
    data = request.get_json(silent=True)
    if data is None:
        raise APIError(400, "bad_request", "Request phải có nội dung JSON")
    return model.model_validate(data)


def pagination() -> tuple[int, int]:
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(200, max(1, int(request.args.get("page_size", 50))))
    except ValueError as exc:
        raise APIError(400, "bad_request", "page và page_size phải là số nguyên") from exc
    return page, size


def paginated(qs, page: int, size: int, serializer=None) -> dict[str, Any]:
    total = qs.count()
    items = qs.skip((page - 1) * size).limit(size)
    ser = serializer or (lambda o: o.to_dict())
    return {"items": [ser(o) for o in items], "total": total, "page": page, "page_size": size,
            "pages": (total + size - 1) // size}


def csv_arg(name: str) -> list[str]:
    raw = request.args.get(name, "")
    return [v.strip() for v in raw.split(",") if v.strip()]
