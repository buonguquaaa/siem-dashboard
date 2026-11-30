"""Timestamp parsing helpers. Everything internal is timezone-aware UTC."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

_SYSLOG_FMT = "%b %d %H:%M:%S"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_syslog_timestamp(text: str, default_year: int | None = None, now: datetime | None = None) -> datetime:
    """Parse 'Mar  5 10:22:01' (no year). Picks the year so that the result is not in the future."""
    now = now or utcnow()
    year = default_year or now.year
    dt = datetime.strptime(" ".join(text.split()), _SYSLOG_FMT).replace(year=year, tzinfo=timezone.utc)
    if default_year is None and dt > now and (dt - now).days > 1:
        dt = dt.replace(year=year - 1)
    return dt


def parse_timestamp(value: Any, default_year: int | None = None) -> datetime:
    """Best-effort parser: datetime, epoch seconds/millis, ISO-8601 (incl. +0000), syslog."""
    if value is None or value == "":
        return utcnow()
    if isinstance(value, datetime):
        return ensure_utc(value)
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:  # milliseconds
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    text = str(value).strip()
    if text.replace(".", "", 1).isdigit():
        return parse_timestamp(float(text))
    iso = text.replace("Z", "+00:00")
    # Suricata uses +0000 (no colon) which fromisoformat accepts on 3.11+, keep a fallback anyway.
    try:
        return ensure_utc(datetime.fromisoformat(iso))
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z"):
        try:
            return ensure_utc(datetime.strptime(text, fmt))
        except ValueError:
            continue
    try:
        return parse_syslog_timestamp(text, default_year)
    except ValueError:
        pass
    raise ValueError(f"Unrecognized timestamp: {text!r}")
