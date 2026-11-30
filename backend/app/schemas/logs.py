from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

SourceType = Literal["firewall", "ids", "auth", "endpoint", "dns", "proxy", "generic"]


class IngestRequest(BaseModel):
    """Either a single `log` or a batch `logs`. Items may be JSON objects or raw string lines."""

    source_type: SourceType | None = None
    log: dict[str, Any] | str | None = None
    logs: list[dict[str, Any] | str] | None = Field(default=None, max_length=5000)

    @model_validator(mode="after")
    def _one_of(self) -> "IngestRequest":
        if (self.log is None) == (self.logs is None):
            raise ValueError("Chỉ gửi một trong hai: 'log' hoặc 'logs'")
        return self

    def items(self) -> list[dict[str, Any] | str]:
        return [self.log] if self.log is not None else list(self.logs or [])
