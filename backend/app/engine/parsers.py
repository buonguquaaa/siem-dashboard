"""Raw-format parsers for real-world log sources.

* Linux `auth.log` / `secure` (sshd, sudo, su, useradd via syslog)
* Suricata `eve.json` (one JSON object per line)
* iptables / UFW kernel log lines (KEY=VALUE format)

Parsers return plain dicts with canonical field names; the normalizer turns them
into NormalizedEvent objects.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterator

from .timeutil import parse_syslog_timestamp, parse_timestamp

# ---------------------------------------------------------------- syslog prefix
_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w\-./]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_RFC3339_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w\-./]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)


def parse_syslog_line(line: str, default_year: int | None = None) -> dict[str, Any] | None:
    line = line.rstrip("\r\n")
    m = _SYSLOG_RE.match(line)
    if m:
        ts = parse_syslog_timestamp(m["ts"], default_year)
    else:
        m = _RFC3339_RE.match(line)
        if not m:
            return None
        ts = parse_timestamp(m["ts"])
    return {
        "timestamp": ts,
        "hostname": m["host"],
        "process": m["proc"],
        "pid": int(m["pid"]) if m["pid"] else None,
        "message": m["msg"],
    }


# ---------------------------------------------------------------- auth.log
_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
_AUTH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("login_failure", re.compile(
        rf"^Failed (?P<method>password|publickey|none|keyboard-interactive/pam) for (?P<invalid>invalid user )?"
        rf"(?P<user>\S+) from {_IP} port (?P<port>\d+)")),
    ("login_success", re.compile(
        rf"^Accepted (?P<method>password|publickey|keyboard-interactive/pam|gssapi-with-mic) for (?P<user>\S+) "
        rf"from {_IP} port (?P<port>\d+)")),
    ("invalid_user", re.compile(rf"^Invalid user (?P<user>\S*) from {_IP}(?: port (?P<port>\d+))?")),
    ("login_failure", re.compile(
        rf"^pam_unix\((?P<svc>[\w-]+):auth\): authentication failure;.*?rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")),
    ("max_auth_attempts", re.compile(
        rf"^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) "
        rf"from {_IP} port (?P<port>\d+)")),
    ("connection_closed", re.compile(
        rf"^Connection closed by (?:(?:authenticating|invalid) user (?P<user>\S+) )?{_IP} port (?P<port>\d+)")),
    ("session_opened", re.compile(
        r"^pam_unix\((?P<svc>sshd|login|systemd-user):session\): session opened for user (?P<user>[^\s(]+)")),
    ("session_closed", re.compile(r"^pam_unix\((?P<svc>[\w-]+):session\): session closed for user (?P<user>[^\s(]+)")),
    ("privilege_escalation", re.compile(
        r"^pam_unix\((?P<svc>su(?:-l)?):session\): session opened for user (?P<target>[^\s(]+)(?:\(uid=\d+\))? "
        r"by (?P<user>[^\s(]*)")),
    ("account_created", re.compile(r"^new user: name=(?P<user>[^,]+),")),
    ("group_membership_changed", re.compile(r"^(?:add|added) '?(?P<user>[^' ]+)'? to (?:group|shadow group) '?(?P<group>[^' ]+)")),
    ("password_changed", re.compile(r"^pam_unix\(passwd:chauthtok\): password changed for (?P<user>\S+)")),
]
# TTY is optional: commands run through a script or `ssh host cmd` have no terminal,
# so sudo leaves the field out.
_SUDO_CMD = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<fail>\d+ incorrect password attempts?) ; )?(?:TTY=(?P<tty>\S+) ; )?PWD=(?P<pwd>.+?) ; "
    r"USER=(?P<target>\S+) ; (?:COMMAND=(?P<cmd>.+))?$"
)
_SUDO_AUTHFAIL = re.compile(r"^pam_unix\(sudo:auth\): authentication failure;.*?ruser=(?P<user>\S*)")


def parse_auth_message(message: str, process: str | None = None) -> dict[str, Any]:
    """Classify a single auth.log message body (without syslog prefix)."""
    proc = (process or "").lower()
    out: dict[str, Any] = {"event_type": "auth_message", "action": None}

    if proc == "sudo" or " : TTY=" in message:
        m = _SUDO_CMD.match(message)
        if m:
            target = m["target"]
            failed = bool(m["fail"])
            out.update(
                username=m["user"],
                event_type="sudo_failure" if failed else ("privilege_escalation" if target == "root" else "sudo_command"),
                action="failure" if failed else "success",
                details={"tty": m["tty"], "pwd": m["pwd"], "target_user": target, "command": m["cmd"], "method": "sudo"},
            )
            return out
        m = _SUDO_AUTHFAIL.match(message)
        if m:
            out.update(username=m["user"] or None, event_type="sudo_failure", action="failure", details={"method": "sudo"})
            return out

    for event_type, pattern in _AUTH_PATTERNS:
        m = pattern.match(message)
        if not m:
            continue
        g = m.groupdict()
        out["event_type"] = event_type
        if g.get("user"):
            out["username"] = g["user"]
        if g.get("ip"):
            out["source_ip"] = g["ip"]
        if g.get("port"):
            out["source_port"] = int(g["port"])
        details: dict[str, Any] = {}
        if g.get("method"):
            details["auth_method"] = g["method"]
        if g.get("invalid"):
            details["invalid_user"] = True
        if g.get("target"):
            details["target_user"] = g["target"]
            details["method"] = "su"
        if g.get("group"):
            details["group"] = g["group"]
        if g.get("svc"):
            details["service"] = g["svc"]
        out["details"] = details
        out["action"] = {
            "login_failure": "failure", "invalid_user": "failure", "max_auth_attempts": "failure",
            "login_success": "success", "privilege_escalation": "success",
        }.get(event_type)
        if proc == "sshd" and event_type in {"login_failure", "login_success", "invalid_user", "max_auth_attempts"}:
            out["dest_port"] = 22
            out["protocol"] = "ssh"
        return out
    return out


def parse_auth_log_line(line: str, default_year: int | None = None) -> dict[str, Any] | None:
    prefix = parse_syslog_line(line, default_year)
    if prefix is None:
        return None
    body = parse_auth_message(prefix["message"], prefix["process"])
    body.update(
        timestamp=prefix["timestamp"],
        hostname=prefix["hostname"],
        raw_message=line.rstrip("\r\n"),
        process=prefix["process"],
        pid=prefix["pid"],
    )
    return body


# ---------------------------------------------------------------- Suricata eve.json
_EVE_TYPE_MAP = {
    "alert": "ids_alert",
    "dns": "dns_query",
    "http": "http_request",
    "tls": "tls_handshake",
    "flow": "network_flow",
    "netflow": "network_flow",
    "anomaly": "protocol_anomaly",
    "fileinfo": "file_transfer",
    "ssh": "ssh_handshake",
    "drop": "ids_drop",
    "stats": "sensor_stats",
}


def parse_eve_record(rec: dict[str, Any]) -> dict[str, Any]:
    eve_type = rec.get("event_type", "unknown")
    out: dict[str, Any] = {
        "timestamp": parse_timestamp(rec.get("timestamp")),
        "source_ip": rec.get("src_ip"),
        "dest_ip": rec.get("dest_ip"),
        "source_port": rec.get("src_port"),
        "dest_port": rec.get("dest_port"),
        "protocol": (rec.get("app_proto") or rec.get("proto") or "").lower() or None,
        "hostname": rec.get("host") or rec.get("in_iface"),
        "event_type": _EVE_TYPE_MAP.get(eve_type, f"ids_{eve_type}"),
        "details": {"eve_event_type": eve_type, "flow_id": rec.get("flow_id")},
    }
    if eve_type == "alert":
        a = rec.get("alert", {}) or {}
        meta = a.get("metadata") or {}
        out["action"] = a.get("action")  # allowed | blocked
        out["details"].update(
            signature=a.get("signature"),
            signature_id=a.get("signature_id"),
            category=a.get("category"),
            ids_severity=a.get("severity"),
            mitre_technique_id=(meta.get("mitre_technique_id") or [None])[0],
            mitre_tactic_name=(meta.get("mitre_tactic_name") or [None])[0],
        )
    elif eve_type == "dns":
        d = rec.get("dns", {}) or {}
        q = d.get("rrname") or (d.get("queries") or [{}])[0].get("rrname")
        out["details"].update(query=q, query_type=d.get("rrtype"), rcode=d.get("rcode"), dns_type=d.get("type"))
    elif eve_type == "http":
        h = rec.get("http", {}) or {}
        out["details"].update(
            url=h.get("url"), http_host=h.get("hostname"), method=h.get("http_method"), status_code=h.get("status"),
            user_agent=h.get("http_user_agent"), bytes_out=h.get("request_body_len"), bytes_in=h.get("length"),
        )
    elif eve_type == "tls":
        t = rec.get("tls", {}) or {}
        out["details"].update(sni=t.get("sni"), ja3=(t.get("ja3") or {}).get("hash"), version=t.get("version"))
    elif eve_type in {"flow", "netflow"}:
        f = rec.get("flow", {}) or rec.get("netflow", {}) or {}
        out["details"].update(bytes_toserver=f.get("bytes_toserver"), bytes_toclient=f.get("bytes_toclient"),
                              state=f.get("state"))
    return out


def iter_eve_json(text: str) -> Iterator[dict[str, Any]]:
    """Yield records from eve.json (NDJSON). Also accepts a JSON array."""
    stripped = text.lstrip()
    if stripped.startswith("["):
        for rec in json.loads(stripped):
            if isinstance(rec, dict):
                yield rec
        return
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            yield rec


# ---------------------------------------------------------------- iptables / UFW
_KV_RE = re.compile(r"\b([A-Z]{2,6})=(\S*)")
_UFW_RE = re.compile(r"\[UFW (?P<act>BLOCK|ALLOW|AUDIT|LIMIT BLOCK)\]")


def parse_iptables_line(line: str, default_year: int | None = None) -> dict[str, Any] | None:
    if "SRC=" not in line or "DST=" not in line:
        return None
    kv = dict(_KV_RE.findall(line))
    prefix = parse_syslog_line(line, default_year)
    ufw = _UFW_RE.search(line)
    act = (ufw["act"] if ufw else ("DROP" if "DROP" in line.upper() else "LOG")).lower()
    action = "deny" if "block" in act or act == "drop" else ("allow" if act == "allow" else "log")
    return {
        "timestamp": prefix["timestamp"] if prefix else None,
        "hostname": prefix["hostname"] if prefix else None,
        "source_ip": kv.get("SRC"),
        "dest_ip": kv.get("DST"),
        "source_port": int(kv["SPT"]) if kv.get("SPT", "").isdigit() else None,
        "dest_port": int(kv["DPT"]) if kv.get("DPT", "").isdigit() else None,
        "protocol": kv.get("PROTO", "").lower() or None,
        "action": action,
        "raw_message": line.rstrip("\r\n"),
        "details": {"in_iface": kv.get("IN"), "out_iface": kv.get("OUT"), "ttl": kv.get("TTL")},
    }


def detect_file_format(filename: str, sample: str) -> str:
    """Guess import format from name + first non-empty line: 'eve_json' | 'auth_log' | 'iptables' | 'ndjson'."""
    name = (filename or "").lower()
    first = next((ln for ln in sample.splitlines() if ln.strip()), "").strip()
    if first.startswith("{") or first.startswith("["):
        if '"event_type"' in sample[:4000] and ('"src_ip"' in sample[:4000] or '"flow_id"' in sample[:4000]):
            return "eve_json"
        return "eve_json" if "eve" in name else "ndjson"
    if "SRC=" in first and "DST=" in first:
        return "iptables"
    if "auth" in name or "secure" in name or parse_syslog_line(first) is not None:
        return "auth_log"
    return "ndjson"

