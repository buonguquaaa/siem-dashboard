"""Rule-based severity classification for normalized events.

Score = base score of event_type, then modifiers (privileged targets, IDS
priority, suspicious tags, ...). The score maps to one of
critical/high/medium/low/info, and the reasons are kept for explainability.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from .normalizer import NormalizedEvent

LEVELS = ("info", "low", "medium", "high", "critical")
LEVEL_RANK = {lvl: i for i, lvl in enumerate(LEVELS)}

BASE_SCORE: dict[str, int] = {
    # auth
    "login_failure": 1, "invalid_user": 1, "max_auth_attempts": 2, "login_success": 0, "session_opened": 0,
    "session_closed": 0, "connection_closed": 0, "sudo_command": 1, "sudo_failure": 2,
    "privilege_escalation": 3, "account_created": 2, "group_membership_changed": 2, "password_changed": 1,
    # network
    "connection_denied": 1, "connection_allowed": 0, "port_scan_probe": 2, "network_flow": 0,
    "protocol_anomaly": 1, "ids_drop": 2,
    # dns / proxy
    "dns_query": 0, "dns_tunnel_suspect": 3, "http_request": 0, "phishing_url_access": 3, "c2_beacon": 3,
    "data_exfiltration": 4,
    # endpoint
    "process_create": 0, "discovery_command": 1, "suspicious_process": 2, "encoded_powershell": 3,
    "scheduled_task_created": 2, "malicious_attachment_opened": 3, "credential_dumping": 4,
    "malware_detected": 4, "lateral_movement": 3,
}
PRIVILEGED_USERS = {"root", "admin", "administrator", "sa", "oracle", "postgres"}
TAG_BUMPS = {
    "dns_tunnel_suspect": (3, "Truy vấn DNS giống tunneling (nhãn dài / entropy cao)"),
    "office_child_process": (3, "Ứng dụng Office mở shell"),
    "obfuscation": (3, "Lệnh bị làm rối (obfuscation)"),
    "large_upload": (3, "Lượng dữ liệu gửi ra lớn bất thường"),
    "credential_dumping": (4, "Dấu hiệu công cụ đánh cắp thông tin đăng nhập"),
    "suid": (3, "Lệnh SUID / nâng quyền"),
}


def score_to_level(score: int) -> str:
    return LEVELS[max(0, min(score, 4))]


def classify(event: "NormalizedEvent", explicit: str | None = None) -> tuple[str, list[str]]:
    """Return (severity, reasons). An explicit valid severity from the source is respected
    as a floor (sources like EDR know better), but our heuristics may still raise it."""
    reasons: list[str] = []
    score = BASE_SCORE.get(event.event_type, 0)
    if score:
        reasons.append(f"event_type={event.event_type}")

    n = event.normalized or {}
    if event.event_type == "ids_alert":
        prio = n.get("ids_severity")
        ids_score = {1: 3, 2: 2, 3: 1}.get(prio if isinstance(prio, int) else -1, 1)
        sig = str(n.get("signature") or "").lower()
        if any(k in sig for k in ("ransom", "cobalt strike", "mimikatz", "exploit kit")):
            ids_score = 4
        score = max(score, ids_score)
        reasons.append(f"IDS mức ưu tiên {prio}")

    user = (event.username or "").lower()
    target = str(n.get("target_user") or "").lower()
    if event.event_type in {"login_failure", "invalid_user", "max_auth_attempts"} and user in PRIVILEGED_USERS:
        score = max(score, 2)
        reasons.append(f"nhắm vào tài khoản đặc quyền ({user})")
    if event.event_type == "login_success" and user in PRIVILEGED_USERS and event.source_ip:
        score = max(score, 2)
        reasons.append("đăng nhập từ xa bằng tài khoản đặc quyền")
    if event.event_type == "privilege_escalation" and (target == "root" or user in PRIVILEGED_USERS):
        reasons.append("nâng quyền lên root")

    for tag in event.tags:
        if tag in TAG_BUMPS:
            bump, why = TAG_BUMPS[tag]
            if bump > score:
                score = bump
            reasons.append(why)

    level = score_to_level(score)
    if explicit and explicit.lower() in LEVEL_RANK and LEVEL_RANK[explicit.lower()] > LEVEL_RANK[level]:
        level = explicit.lower()
        reasons.append("mức độ do nguồn log cung cấp")
    return level, reasons


def max_severity(levels: list[str]) -> str:
    return max(levels, key=lambda lv: LEVEL_RANK.get(lv, 0)) if levels else "info"
