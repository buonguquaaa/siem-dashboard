"""Consistent JSON error envelope: {"error": {"code", "message", "details"}}."""
from __future__ import annotations

from typing import Any

import structlog
from flask import Flask, jsonify
from pydantic import ValidationError
from werkzeug.exceptions import HTTPException

log = structlog.get_logger(__name__)


class APIError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details


def _body(code: str, message: str, details: Any = None) -> dict:
    return {"error": {"code": code, "message": message, "details": details}}


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(APIError)
    def _api(e: APIError):
        return jsonify(_body(e.code, e.message, e.details)), e.status

    @app.errorhandler(ValidationError)
    def _validation(e: ValidationError):
        details = [{"loc": ".".join(str(x) for x in err["loc"]), "msg": err["msg"]} for err in e.errors()]
        return jsonify(_body("validation_error", "Request validation failed", details)), 422

    @app.errorhandler(HTTPException)
    def _http(e: HTTPException):
        return jsonify(_body(e.name.lower().replace(" ", "_"), e.description or e.name)), e.code or 500

    @app.errorhandler(Exception)
    def _unhandled(e: Exception):  # pragma: no cover - defensive
        log.exception("api.unhandled_error")
        return jsonify(_body("internal_error", "Internal server error")), 500
