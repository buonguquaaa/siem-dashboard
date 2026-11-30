"""Seed demo users and the default correlation rule pack (idempotent)."""
from __future__ import annotations

import os
from typing import Any

import structlog

from app.models import CorrelationRule, User
from app.security import hash_password

log = structlog.get_logger(__name__)

PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
FAILED_AUTH = {"field": "event_type", "op": "in", "value": ["login_failure", "invalid_user", "max_auth_attempts"]}

# Demo accounts — override via env in any shared deployment.
DEMO_USERS = [
    {"email": os.getenv("SEED_ADMIN_EMAIL", "admin@siem.local"), "username": "soc_admin",
     "password": os.getenv("SEED_ADMIN_PASSWORD", "Admin@12345"), "role": "admin"},
    {"email": os.getenv("SEED_ANALYST_EMAIL", "analyst@siem.local"), "username": "tier1_analyst",
     "password": os.getenv("SEED_ANALYST_PASSWORD", "Analyst@12345"), "role": "analyst"},
]

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "name": "SSH Brute Force", "rule_type": "threshold", "severity": "high",
        "description": "Từ 10 lần đăng nhập SSH/PAM thất bại trở lên từ cùng một IP trong 2 phút.",
        "group_by": ["source_ip"], "window_seconds": 120, "cooldown_seconds": 600,
        "mitre_tactics": ["Credential Access"], "mitre_techniques": ["T1110.001"],
        "definition": {"conditions": [FAILED_AUTH], "count": 10},
    },
    {
        "name": "Password Spraying", "rule_type": "aggregation", "severity": "high",
        "description": "Một IP đăng nhập thất bại với từ 8 tài khoản khác nhau trở lên trong 5 phút (thử 1 mật khẩu cho nhiều user).",
        "group_by": ["source_ip"], "window_seconds": 300, "cooldown_seconds": 900,
        "mitre_tactics": ["Credential Access"], "mitre_techniques": ["T1110.003"],
        "definition": {"conditions": [FAILED_AUTH], "target_field": "username", "threshold": 8},
    },
    {
        "name": "Port Scan Detected", "rule_type": "aggregation", "severity": "medium",
        "description": "Một IP dò từ 15 cổng đích khác nhau trở lên trong 60 giây.",
        "group_by": ["source_ip"], "window_seconds": 60, "cooldown_seconds": 600,
        "mitre_tactics": ["Discovery"], "mitre_techniques": ["T1046"],
        "definition": {"conditions": [{"field": "source_type", "op": "in", "value": ["firewall", "ids"]},
                                      {"field": "dest_port", "op": "exists"}],
                       "target_field": "dest_port", "threshold": 15},
    },
    {
        "name": "Brute Force Followed by Successful Login", "rule_type": "sequence", "severity": "critical",
        "description": "Từ 5 lần đăng nhập sai rồi đăng nhập thành công từ cùng một IP trong 10 phút "
                       "— nhiều khả năng mật khẩu đã bị đoán ra.",
        "group_by": ["source_ip"], "window_seconds": 600, "cooldown_seconds": 1800,
        "mitre_tactics": ["Credential Access", "Initial Access"], "mitre_techniques": ["T1110", "T1078"],
        "definition": {"steps": [
            {"name": "failed_logins", "conditions": [FAILED_AUTH], "min_count": 5},
            {"name": "successful_login", "conditions": [{"field": "event_type", "value": "login_success"}]},
        ]},
    },
    {
        "name": "Account Takeover then Privilege Escalation", "rule_type": "sequence", "severity": "critical",
        "description": "Cùng một tài khoản: sai từ 3 lần -> đăng nhập được -> lên root bằng sudo/su, trong 15 phút.",
        "group_by": ["username"], "window_seconds": 900, "cooldown_seconds": 1800,
        "mitre_tactics": ["Credential Access", "Privilege Escalation"],
        "mitre_techniques": ["T1110", "T1078", "T1548.003"],
        "definition": {"steps": [
            {"name": "failed_logins", "conditions": [FAILED_AUTH], "min_count": 3},
            {"name": "successful_login", "conditions": [{"field": "event_type", "value": "login_success"}]},
            {"name": "privilege_escalation",
             "conditions": [{"field": "event_type", "value": "privilege_escalation"}]},
        ]},
    },
    {
        "name": "SSH Lateral Movement", "rule_type": "aggregation", "severity": "high",
        "description": "Một tài khoản SSH từ IP nội bộ vào từ 3 máy khác nhau trở lên trong 10 phút.",
        "group_by": ["username"], "window_seconds": 600, "cooldown_seconds": 1800,
        "mitre_tactics": ["Lateral Movement"], "mitre_techniques": ["T1021.004"],
        "definition": {"conditions": [{"field": "event_type", "value": "login_success"},
                                      {"field": "source_ip", "op": "in_cidr", "value": PRIVATE_NETS}],
                       "target_field": "hostname", "threshold": 3},
    },
    {
        "name": "DNS Tunneling Suspected", "rule_type": "threshold", "severity": "high",
        "description": "Từ 10 truy vấn DNS dài / có entropy cao trở lên từ một máy trong 2 phút.",
        "group_by": ["source_ip"], "window_seconds": 120, "cooldown_seconds": 900,
        "mitre_tactics": ["Command and Control"], "mitre_techniques": ["T1071.004"],
        "definition": {"conditions": [{"field": "tags", "op": "contains", "value": "dns_tunnel_suspect"}],
                       "count": 10},
    },
    {
        "name": "DNS Exfiltration — High Unique Subdomains", "rule_type": "aggregation", "severity": "high",
        "description": "Một máy truy vấn từ 20 subdomain khác nhau trở lên của cùng một domain trong 5 phút.",
        "group_by": ["source_ip", "normalized.base_domain"], "window_seconds": 300, "cooldown_seconds": 900,
        "mitre_tactics": ["Exfiltration"], "mitre_techniques": ["T1048.003"],
        "definition": {"conditions": [{"field": "event_type", "value": "dns_query"},
                                      {"field": "normalized.query_length", "op": "gte", "value": 30}],
                       "target_field": "normalized.subdomain", "threshold": 20},
    },
    {
        "name": "Phishing to Execution to C2", "rule_type": "sequence", "severity": "critical",
        "description": "Trên cùng một máy: mở link/file phishing -> chạy script đáng ngờ -> kết nối tới máy chủ C2, "
                       "trong 15 phút.",
        "group_by": ["hostname"], "window_seconds": 900, "cooldown_seconds": 1800,
        "mitre_tactics": ["Initial Access", "Execution", "Command and Control"],
        "mitre_techniques": ["T1566", "T1059", "T1071"],
        "definition": {"steps": [
            {"name": "phishing", "conditions": [
                {"field": "event_type", "op": "in", "value": ["phishing_url_access", "email_attachment_delivered"]}]},
            {"name": "execution", "conditions": [{"any": [
                {"field": "event_type", "op": "in",
                 "value": ["malicious_attachment_opened", "encoded_powershell", "suspicious_process"]},
                {"field": "tags", "op": "eq", "value": "encoded_powershell"}]}]},
            {"name": "command_and_control", "conditions": [{"any": [
                {"field": "event_type", "value": "c2_beacon"},
                {"all": [{"field": "event_type", "value": "ids_alert"},
                         {"field": "mitre_tactic", "op": "contains", "value": "command"}]}]}]},
        ]},
    },
    {
        "name": "C2 Beaconing", "rule_type": "threshold", "severity": "high",
        "description": "Từ 5 kết nối tới đích độc hại / C2 trở lên từ một máy trong 5 phút.",
        "group_by": ["hostname"], "window_seconds": 300, "cooldown_seconds": 900,
        "mitre_tactics": ["Command and Control"], "mitre_techniques": ["T1071.001"],
        "definition": {"conditions": [{"field": "event_type", "value": "c2_beacon"}], "count": 5},
    },
    {
        "name": "Privilege Escalation then Persistence", "rule_type": "sequence", "severity": "high",
        "description": "Trên cùng một máy: nâng quyền rồi tạo scheduled task / cron để duy trì truy cập, trong 10 phút.",
        "group_by": ["hostname"], "window_seconds": 600, "cooldown_seconds": 1800,
        "mitre_tactics": ["Privilege Escalation", "Persistence"], "mitre_techniques": ["T1548", "T1053"],
        "definition": {"steps": [
            {"name": "privilege_escalation", "conditions": [{"any": [
                {"field": "event_type", "value": "privilege_escalation"},
                {"field": "tags", "op": "eq", "value": "suid"}]}]},
            {"name": "persistence", "conditions": [{"field": "event_type", "value": "scheduled_task_created"}]},
        ]},
    },
    {
        "name": "Repeated sudo Failures", "rule_type": "threshold", "severity": "medium",
        "description": "Cùng một user nhập sai mật khẩu sudo từ 3 lần trở lên trong 5 phút.",
        "group_by": ["username"], "window_seconds": 300, "cooldown_seconds": 900,
        "mitre_tactics": ["Privilege Escalation"], "mitre_techniques": ["T1548.003"],
        "definition": {"conditions": [{"field": "event_type", "value": "sudo_failure"}], "count": 3},
    },
    {
        "name": "New Local Account Created", "rule_type": "threshold", "severity": "medium",
        "description": "Có tài khoản local mới được tạo (có thể là tài khoản backdoor để duy trì truy cập).",
        "group_by": ["hostname", "username"], "window_seconds": 60, "cooldown_seconds": 300,
        "mitre_tactics": ["Persistence"], "mitre_techniques": ["T1136.001"],
        "definition": {"conditions": [{"field": "event_type", "value": "account_created"}], "count": 1},
    },
    {
        "name": "High Severity IDS Alert", "rule_type": "threshold", "severity": "high",
        "description": "Suricata/IDS bắt được chữ ký mức cao hoặc nghiêm trọng (gộp theo IP nguồn + chữ ký).",
        "group_by": ["source_ip", "normalized.signature_id"], "window_seconds": 60, "cooldown_seconds": 900,
        "mitre_tactics": [], "mitre_techniques": [],
        "definition": {"conditions": [{"field": "event_type", "value": "ids_alert"},
                                      {"field": "severity", "op": "in", "value": ["high", "critical"]}],
                       "count": 1},
    },
    {
        "name": "Credential Dumping Tool", "rule_type": "threshold", "severity": "critical",
        "description": "Phát hiện dấu hiệu Mimikatz / dump LSASS trên máy trạm (đánh cắp thông tin đăng nhập).",
        "group_by": ["hostname"], "window_seconds": 60, "cooldown_seconds": 600,
        "mitre_tactics": ["Credential Access"], "mitre_techniques": ["T1003"],
        "definition": {"conditions": [{"field": "event_type", "value": "credential_dumping"}], "count": 1},
    },
]


def seed_users() -> int:
    created = 0
    for u in DEMO_USERS:
        if not User.objects(email=u["email"]).first():
            User(email=u["email"], username=u["username"], password_hash=hash_password(u["password"]),
                 role=u["role"]).save()
            created += 1
    return created


def seed_rules() -> int:
    created = 0
    for r in DEFAULT_RULES:
        existing = CorrelationRule.objects(name=r["name"]).first()
        if not existing:
            CorrelationRule(is_builtin=True, created_by="system", **r).save()
            created += 1
        elif existing.is_builtin and existing.description != r["description"]:
            # Keep built-in descriptions current (e.g. translations) without touching analyst-tuned logic.
            existing.update(set__description=r["description"])
    return created


def seed_all() -> dict[str, int]:
    res = {"users": seed_users(), "rules": seed_rules()}
    log.info("seed.done", **res)
    return res


if __name__ == "__main__":  # python -m app.services.seed
    from app import create_app

    create_app(seed=False)
    print(seed_all())
