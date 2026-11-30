from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Status = Literal["new", "acknowledged", "investigating", "resolved", "false_positive"]


class AlertStatusUpdate(BaseModel):
    status: Status
    note: str | None = Field(default=None, max_length=5000)


class AlertNoteCreate(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


class AlertAssign(BaseModel):
    assignee: str | None = Field(default=None, max_length=64)
