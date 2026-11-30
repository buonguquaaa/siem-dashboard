from __future__ import annotations

import re

from bson import ObjectId
from flask import Blueprint, current_app, jsonify, request
from mongoengine.queryset.visitor import Q

from app.engine.timeutil import parse_timestamp
from app.errors import APIError
from app.models import LogEvent
from app.schemas import IngestRequest
from app.security import require_auth
from app.services.ingestion import import_file, ingest

from .common import csv_arg, paginated, pagination, parse_body

bp = Blueprint("logs", __name__)
ALLOWED_FORMATS = {"auto", "auth_log", "eve_json", "iptables", "ndjson"}


@bp.post("/logs/ingest")
@require_auth()
def ingest_logs():
    body = parse_body(IngestRequest)
    res = ingest(body.items(), body.source_type, ingest_source="api")
    status = 201 if res.accepted else 422
    return jsonify(res.to_dict()), status


@bp.post("/logs/import-file")
@require_auth()
def import_logs():
    cfg = current_app.config["SIEM"]
    f = request.files.get("file")
    if f is None or not f.filename:
        raise APIError(400, "bad_request", "Thiếu file tải lên (trường 'file')")
    fmt = request.form.get("format", "auto")
    if fmt not in ALLOWED_FORMATS:
        raise APIError(400, "bad_request", f"Định dạng phải là một trong {sorted(ALLOWED_FORMATS)}")
    content = f.read(cfg.MAX_IMPORT_BYTES + 1)
    if len(content) > cfg.MAX_IMPORT_BYTES:
        raise APIError(413, "file_too_large", f"File tối đa {cfg.MAX_IMPORT_BYTES // (1024 * 1024)} MB")
    year = request.form.get("year")
    res = import_file(f.filename, content, None if fmt == "auto" else fmt,
                      default_year=int(year) if year and year.isdigit() else None)
    return jsonify(res), 201 if res["accepted"] else 422


def build_query() -> Q:
    q = Q()
    if st := csv_arg("source_type"):
        q &= Q(source_type__in=st)
    if sev := csv_arg("severity"):
        q &= Q(severity__in=sev)
    if et := csv_arg("event_type"):
        q &= Q(event_type__in=et)
    for field in ("source_ip", "dest_ip", "username", "hostname", "mitre_technique"):
        if v := request.args.get(field):
            q &= Q(**{field: v.strip()})
    try:
        if start := request.args.get("start"):
            q &= Q(timestamp__gte=parse_timestamp(start))
        if end := request.args.get("end"):
            q &= Q(timestamp__lte=parse_timestamp(end))
    except ValueError as exc:
        raise APIError(400, "bad_request", str(exc)) from exc
    if kw := request.args.get("q", "").strip()[:200]:
        rx = re.compile(re.escape(kw), re.IGNORECASE)
        q &= (Q(raw_message=rx) | Q(username=rx) | Q(hostname=rx) | Q(event_type=rx) | Q(source_ip=rx))
    return q


@bp.get("/logs")
@require_auth()
def list_logs():
    page, size = pagination()
    qs = LogEvent.objects(build_query()).exclude("raw").order_by("-timestamp")
    return jsonify(paginated(qs, page, size))


@bp.get("/logs/<log_id>")
@require_auth()
def get_log(log_id: str):
    if not ObjectId.is_valid(log_id):
        raise APIError(404, "not_found", "Không tìm thấy log")
    ev = LogEvent.objects(id=log_id).first()
    if not ev:
        raise APIError(404, "not_found", "Không tìm thấy log")
    d = ev.to_dict()
    d["raw"] = ev.raw
    return jsonify(d)


@bp.get("/logs/facets")
@require_auth()
def facets():
    """Distinct values for filter dropdowns."""
    out = {}
    for field in ("source_type", "severity", "event_type"):
        out[field] = sorted(v for v in LogEvent.objects.distinct(field) if v)[:200]
    return jsonify(out)
