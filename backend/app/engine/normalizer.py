"""Log normalization: turn heterogeneous raw input into a common event schema.

A Normalizer Registry maps `source_type` -> normalizer function. Each normalizer
accepts either a dict (structured JSON from an agent / API) or a raw string line
(auth.log, iptables, ...) and returns a `NormalizedEvent`. Severity is assigned
afterwards by `app.engine.severity.classify`.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from datetime import datetime
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import parsers
from .severity import classify
from .timeutil import parse_timestamp

SOURCE_TYPES = ("firewall", "ids", "auth", "endpoint", "dns", "proxy", "generic")


class NormalizationError(ValueError):
    pass


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    timestamp: datetime
    source_type: str
    source_ip: str | None = None
    dest_ip: str | None = None
    source_port: int | None = None
    dest_port: int | None = None
    protocol: str | None = None
    hostname: str | None = None
    username: str | None = None
    event_type: str = "unknown"
    action: str | None = None
    severity: str = "info"
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    raw_message: str | None = None
    normalized: dict[str, Any] = Field(default_factory=dict)
    raw: Any = None
    tags: list[str] = Field(default_factory=list)

    @field_validator("source_ip", "dest_ip")
    @classmethod
    def _valid_ip(cls, v: str | None) -> str | None:
        if v in (None, "", "-"):
            return None
        v = str(v).strip()
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return v  # keep hostnames / odd values rather than dropping evidence

    @field_validator("source_port", "dest_port", mode="before")
    @classmethod
    def _port(cls, v: Any) -> int | None:
        if v in (None, "", "-"):
            return None
        try:
            p = int(v)
        except (TypeError, ValueError):
            return None
        return p if 0 <= p <= 65535 else None

    def to_record(self) -> dict[str, Any]:
        return self.model_dump()


# --------------------------------------------------------------------- MITRE defaults
# event_type -> (tactic, technique). Explicit values in the input always win.
EVENT_MITRE: dict[str, tuple[str, str]] = {
    "login_failure": ("Credential Access", "T1110"),
    "invalid_user": ("Credential Access", "T1110.001"),
    "max_auth_attempts": ("Credential Access", "T1110.001"),
    "privilege_escalation": ("Privilege Escalation", "T1548.003"),
    "sudo_failure": ("Privilege Escalation", "T1548.003"),
    "account_created": ("Persistence", "T1136.001"),
    "group_membership_changed": ("Persistence", "T1098"),
    "scheduled_task_created": ("Persistence", "T1053"),
    "encoded_powershell": ("Execution", "T1059.001"),
    "suspicious_process": ("Execution", "T1059"),
    "malicious_attachment_opened": ("Initial Access", "T1566.001"),
    "phishing_url_access": ("Initial Access", "T1566.002"),
    "c2_beacon": ("Command and Control", "T1071.001"),
    "dns_tunnel_suspect": ("Command and Control", "T1071.004"),
    "data_exfiltration": ("Exfiltration", "T1048"),
    "port_scan_probe": ("Discovery", "T1046"),
    "credential_dumping": ("Credential Access", "T1003"),
    "discovery_command": ("Discovery", "T1082"),
    "lateral_movement": ("Lateral Movement", "T1021.004"),
}

_IDS_KEYWORDS: list[tuple[re.Pattern[str], tuple[str, str]]] = [
    (re.compile(r"scan|nmap|masscan|Network Scan", re.I), ("Discovery", "T1046")),
    (re.compile(r"brute|login attempt|ssh.*(auth|login)", re.I), ("Credential Access", "T1110")),
    (re.compile(r"dns.*(tunnel|iodine|dnscat)|tunnel.*dns", re.I), ("Command and Control", "T1071.004")),
    (re.compile(r"cnc|c2|command and control|beacon|cobalt", re.I), ("Command and Control", "T1071")),
    (re.compile(r"exfil", re.I), ("Exfiltration", "T1048")),
    (re.compile(r"phish", re.I), ("Initial Access", "T1566")),
    (re.compile(r"exploit|CVE-|Attempted .*Privilege Gain|web application attack", re.I), ("Initial Access", "T1190")),
    (re.compile(r"trojan|malware|ransom", re.I), ("Execution", "T1204")),
]

_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "@timestamp", "time", "ts", "event_time", "date"),
    "source_ip": ("source_ip", "src_ip", "src", "srcip", "client_ip", "remote_addr", "ip"),
    "dest_ip": ("dest_ip", "dst_ip", "dst", "destination_ip", "dstip", "server_ip"),
    "source_port": ("source_port", "src_port", "spt", "sport"),
    "dest_port": ("dest_port", "dst_port", "dpt", "dport", "port"),
    "protocol": ("protocol", "proto", "transport"),
    "hostname": ("hostname", "host", "computer_name", "device", "agent_hostname"),
    "username": ("username", "user", "user_name", "account", "uid_name"),
    "event_type": ("event_type", "type", "category_event"),
    "action": ("action", "outcome", "result", "disposition"),
    "raw_message": ("raw_message", "message", "msg", "log"),
}
_COMMON = set(_ALIASES) | {"severity", "mitre_tactic", "mitre_technique", "tags", "source_type"}


def _pick(data: dict[str, Any], field: str) -> Any:
    for key in _ALIASES[field]:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return None


def _extract_common(data: dict[str, Any]) -> dict[str, Any]:
    out = {f: _pick(data, f) for f in _ALIASES}
    for f in ("severity", "mitre_tactic", "mitre_technique"):
        if data.get(f):
            out[f] = data[f]
    if isinstance(data.get("tags"), list):
        out["tags"] = [str(t) for t in data["tags"]]
    consumed = {k for f in _ALIASES for k in _ALIASES[f]} | _COMMON
    out["normalized"] = {k: v for k, v in data.items() if k not in consumed}
    return {k: v for k, v in out.items() if v is not None}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base_domain(name: str) -> str:
    labels = [x for x in name.strip(".").split(".") if x]
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


# --------------------------------------------------------------------- registry
Normalizer = Callable[[Any, dict[str, Any]], dict[str, Any]]
REGISTRY: dict[str, Normalizer] = {}


def register(source_type: str) -> Callable[[Normalizer], Normalizer]:
    def deco(fn: Normalizer) -> Normalizer:
        REGISTRY[source_type] = fn
        return fn

    return deco


def _merge_parsed(base: dict[str, Any], parsed: dict[str, Any]) -> dict[str, Any]:
    """Merge parser output under explicitly provided fields (explicit input wins)."""
    details = parsed.pop("details", None) or {}
    for k, v in parsed.items():
        if v is not None and base.get(k) in (None, ""):
            base[k] = v
    base.setdefault("normalized", {}).update({k: v for k, v in details.items() if v is not None})
    return base


@register("auth")
def normalize_auth(raw: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, str):
        parsed = parsers.parse_auth_log_line(raw, ctx.get("default_year"))
        if parsed is None:
            parsed = parsers.parse_auth_message(raw)
            parsed["raw_message"] = raw
        return _merge_parsed({}, parsed)
    base = _extract_common(raw)
    msg = base.get("raw_message")
    if msg and not raw.get("event_type"):
        parsed = parsers.parse_auth_log_line(msg, ctx.get("default_year"))
        if parsed is None:
            parsed = parsers.parse_auth_message(msg, raw.get("process"))
        parsed.pop("raw_message", None)
        _merge_parsed(base, parsed)
    return base


@register("ids")
def normalize_ids(raw: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, str):
        import json

        raw = json.loads(raw)
    eve_type = raw.get("event_type")
    if eve_type in parsers._EVE_TYPE_MAP and ("src_ip" in raw or "flow_id" in raw or eve_type == "stats"):
        parsed = parsers.parse_eve_record(raw)
        base: dict[str, Any] = {k: raw[k] for k in ("mitre_tactic", "mitre_technique", "severity") if raw.get(k)}
        _merge_parsed(base, parsed)
        sig = base["normalized"].get("signature")
        if sig:
            base["raw_message"] = f"[{base['normalized'].get('signature_id')}] {sig}"
        n = base["normalized"]
        if base.get("event_type") == "dns_query" and n.get("query"):
            _dns_features(base, n["query"])
        if n.get("mitre_technique_id") and not base.get("mitre_technique"):
            base["mitre_technique"] = n["mitre_technique_id"]
            if n.get("mitre_tactic_name"):
                base["mitre_tactic"] = n["mitre_tactic_name"].replace("_", " ").title()
        elif sig and not base.get("mitre_technique"):
            text = f"{sig} {n.get('category') or ''}"
            for pat, (tactic, tech) in _IDS_KEYWORDS:
                if pat.search(text):
                    base["mitre_tactic"], base["mitre_technique"] = tactic, tech
                    break
        return base
    base = _extract_common(raw)
    base.setdefault("event_type", "ids_alert")
    return base


@register("firewall")
def normalize_firewall(raw: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, str):
        parsed = parsers.parse_iptables_line(raw, ctx.get("default_year"))
        if parsed is None:
            raise NormalizationError("Unrecognized firewall line (expected iptables/UFW KEY=VALUE format)")
        base = _merge_parsed({}, parsed)
    else:
        base = _extract_common(raw)
        msg = base.get("raw_message")
        if msg and "SRC=" in str(msg) and not base.get("source_ip"):
            parsed = parsers.parse_iptables_line(str(msg), ctx.get("default_year")) or {}
            parsed.pop("raw_message", None)
            _merge_parsed(base, parsed)
    action = str(base.get("action") or "").lower()
    if action in {"deny", "drop", "block", "blocked", "reject", "denied"}:
        base["action"] = "deny"
    elif action in {"allow", "accept", "accepted", "permit", "allowed", "pass"}:
        base["action"] = "allow"
    if not base.get("event_type"):
        base["event_type"] = {"deny": "connection_denied", "allow": "connection_allowed"}.get(
            base.get("action") or "", "firewall_event"
        )
    return base


_ENDPOINT_PATTERNS: list[tuple[re.Pattern[str], str, list[str]]] = [
    (re.compile(r"powershell(\.exe)?\b.*\s-(e|en|enc|encodedcommand)\s", re.I), "encoded_powershell", ["obfuscation"]),
    (re.compile(r"schtasks(\.exe)?\s+/create|New-ScheduledTask|Register-ScheduledTask", re.I), "scheduled_task_created", []),
    (re.compile(r"\bcrontab\b\s+(-l\s*\|.*)?(-e|-|\S+\.cron)|/etc/cron\.|echo .*>>\s*/etc/crontab", re.I),
     "scheduled_task_created", ["cron"]),
    (re.compile(r"mimikatz|sekurlsa|lsass.*(dump|minidump)|procdump.*lsass", re.I), "credential_dumping", []),
    (re.compile(r"chmod\s+[ug]?\+s|chmod\s+[4-7][0-7]{3}\s|pkexec|sudo\s+-i|sudo\s+su\b", re.I), "privilege_escalation", ["suid"]),
    (re.compile(r"\b(whoami|net\s+user|net\s+group|systeminfo|ipconfig\s+/all|id\s*$|uname\s+-a)\b", re.I),
     "discovery_command", []),
    (re.compile(r"(curl|wget|certutil.*-urlcache|Invoke-WebRequest|iwr)\b.*https?://", re.I), "suspicious_process", ["download"]),
]
_OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"}


@register("endpoint")
def normalize_endpoint(raw: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, str):
        raw = {"command_line": raw}
    base = _extract_common(raw)
    n = base.setdefault("normalized", {})
    cmd = str(n.get("command_line") or "")
    proc = str(n.get("process_name") or "").lower()
    parent = str(n.get("parent_process") or "").lower()
    tags = set(base.get("tags", []))
    derived = None
    if parent in _OFFICE_PARENTS and proc in _SHELLS:
        derived = "malicious_attachment_opened"
        tags.add("office_child_process")
    for pat, etype, extra in _ENDPOINT_PATTERNS:
        if cmd and pat.search(cmd):
            derived = derived or etype
            tags.update(extra)
            if etype != derived:
                tags.add(etype)
            break
    if not base.get("event_type"):
        base["event_type"] = derived or ("process_create" if cmd or proc else "endpoint_event")
    elif derived and derived != base["event_type"]:
        tags.add(derived)
    base["tags"] = sorted(tags)
    if not base.get("raw_message") and cmd:
        base["raw_message"] = cmd
    return base


def _dns_features(base: dict[str, Any], query: str) -> None:
    n = base.setdefault("normalized", {})
    q = query.strip(".").lower()
    labels = q.split(".")
    sub = ".".join(labels[:-2]) if len(labels) > 2 else ""
    longest = max((len(x) for x in labels), default=0)
    entropy = round(shannon_entropy(sub.replace(".", "")), 3)
    n.update(query=q, base_domain=base_domain(q), subdomain=sub, query_length=len(q),
             longest_label=longest, subdomain_entropy=entropy, label_count=len(labels))
    qtype = str(n.get("query_type") or "").upper()
    suspicious = longest >= 40 or len(q) >= 90 or (entropy >= 3.8 and len(sub) >= 24)
    if suspicious or (qtype in {"TXT", "NULL"} and len(sub) >= 30):
        tags = set(base.get("tags", []))
        tags.add("dns_tunnel_suspect")
        base["tags"] = sorted(tags)


@register("dns")
def normalize_dns(raw: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, str):
        raw = {"query": raw}
    base = _extract_common(raw)
    n = base.setdefault("normalized", {})
    q = n.get("query") or n.get("qname") or n.get("domain")
    if q:
        _dns_features(base, str(q))
        base.setdefault("raw_message", f"DNS {n.get('query_type', 'A')} {n['query']}")
    base.setdefault("event_type", "dns_query")
    base.setdefault("protocol", "dns")
    base.setdefault("dest_port", 53)
    return base


@register("proxy")
def normalize_proxy(raw: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, str):
        raw = {"url": raw}
    base = _extract_common(raw)
    n = base.setdefault("normalized", {})
    url = str(n.get("url") or "")
    m = re.match(r"^(?:https?://)?([^/:?#]+)", url)
    if m:
        n["domain"] = m.group(1).lower()
    category = str(n.get("category") or "").lower()
    if not base.get("event_type"):
        if category in {"phishing", "malicious", "malware"}:
            base["event_type"] = "phishing_url_access" if category == "phishing" else "c2_beacon"
        else:
            base["event_type"] = "http_request"
    try:
        if int(n.get("bytes_out") or 0) >= 50_000_000:
            base["tags"] = sorted(set(base.get("tags", [])) | {"large_upload"})
    except (TypeError, ValueError):
        pass
    base.setdefault("raw_message", f"{n.get('method', 'GET')} {url} -> {n.get('status_code', '-')}")
    return base


@register("generic")
def normalize_generic(raw: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, str):
        parsed = parsers.parse_syslog_line(raw, ctx.get("default_year"))
        base: dict[str, Any] = {"raw_message": raw, "event_type": "generic_log"}
        if parsed:
            base.update(timestamp=parsed["timestamp"], hostname=parsed["hostname"],
                        normalized={"process": parsed["process"], "message": parsed["message"]})
        return base
    base = _extract_common(raw)
    base.setdefault("event_type", "generic_event")
    return base


# --------------------------------------------------------------------- public API
def normalize(raw: Any, source_type: str | None = None, *, default_year: int | None = None) -> NormalizedEvent:
    """Normalize one raw log (dict or string) into a NormalizedEvent with severity."""
    if isinstance(raw, dict):
        source_type = source_type or raw.get("source_type")
    st = (source_type or "generic").lower()
    if st not in REGISTRY:
        raise NormalizationError(f"Unknown source_type {st!r}. Supported: {', '.join(SOURCE_TYPES)}")
    if not isinstance(raw, (dict, str)):
        raise NormalizationError("Log must be a JSON object or a string line")
    data = REGISTRY[st](raw, {"default_year": default_year})
    data["source_type"] = st
    data["timestamp"] = parse_timestamp(data.get("timestamp") or (raw.get("timestamp") if isinstance(raw, dict) else None))
    if not data.get("raw_message"):
        data["raw_message"] = raw if isinstance(raw, str) else None
    tags = data.get("tags") or []
    if not data.get("mitre_technique"):
        key = data.get("event_type")
        if key not in EVENT_MITRE:
            key = next((t for t in tags if t in EVENT_MITRE), None)
        if key:
            data["mitre_tactic"], data["mitre_technique"] = EVENT_MITRE[key]
    data["raw"] = raw
    for k in ("source_port", "dest_port"):
        if k in data and isinstance(data[k], str) and not data[k].isdigit():
            data.pop(k)
    try:
        event = NormalizedEvent(**data)
    except Exception as exc:  # pydantic ValidationError
        raise NormalizationError(str(exc)) from exc
    level, reasons = classify(event, explicit=data.get("severity"))
    event.severity = level
    if reasons:
        event.normalized["severity_reasons"] = reasons
    return event
