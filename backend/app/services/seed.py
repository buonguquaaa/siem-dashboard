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
        "description": "10+ failed SSH/PAM authentications from one source IP within 2 minutes.",
        "group_by": ["source_ip"], "window_seconds": 120, "cooldown_seconds": 600,
        "mitre_tactics": ["Credential Access"], "mitre_techniques": ["T1110.001"],
        "definition": {"conditions": [FAILED_AUTH], "count": 10},
    },
    {
        "name": "Password Spraying", "rule_type": "aggregation", "severity": "high",
        "description": "One source IP fails authentication against 8+ distinct usernames within 5 minutes.",
        "group_by": ["source_ip"], "window_seconds": 300, "cooldown_seconds": 900,
        "mitre_tactics": ["Credential Access"], "mitre_techniques": ["T1110.003"],
        "definition": {"conditions": [FAILED_AUTH], "target_field": "username", "threshold": 8},
    },
    {
        "name": "Port Scan Detected", "rule_type": "aggregation", "severity": "medium",
        "description": "One source IP probes 15+ distinct destination ports within 60 seconds.",
        "group_by": ["source_ip"], "window_seconds": 60, "cooldown_seconds": 600,
        "mitre_tactics": ["Discovery"], "mitre_techniques": ["T1046"],
        "definition": {"conditions": [{"field": "source_type", "op": "in", "value": ["firewall", "ids"]},
                                      {"field": "dest_port", "op": "exists"}],
                       "target_field": "dest_port", "threshold": 15},
    },
    {
        "name": "Brute Force Followed by Successful Login", "rule_type": "sequence", "severity": "critical",
        "description": "5+ failed logins then a successful login from the same source IP within 10 minutes "
                       "— likely valid credentials were guessed.",
        "group_by": ["source_ip"], "window_seconds": 600, "cooldown_seconds": 1800,
        "mitre_tactics": ["Credential Access", "Initial Access"], "mitre_techniques": ["T1110", "T1078"],
        "definition": {"steps": [
            {"name": "failed_logins", "conditions": [FAILED_AUTH], "min_count": 5},
            {"name": "successful_login", "conditions": [{"field": "event_type", "value": "login_success"}]},
        ]},
    },
    {
        "name": "Account Takeover then Privilege Escalation", "rule_type": "sequence", "severity": "critical",
        "description": "Same account: 3+ failures -> success -> root via sudo/su within 15 minutes.",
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
        "description": "One account logs in over SSH from internal addresses to 3+ distinct hosts within 10 minutes.",
        "group_by": ["username"], "window_seconds": 600, "cooldown_seconds": 1800,
        "mitre_tactics": ["Lateral Movement"], "mitre_techniques": ["T1021.004"],
        "definition": {"conditions": [{"field": "event_type", "value": "login_success"},
                                      {"field": "source_ip", "op": "in_cidr", "value": PRIVATE_NETS}],
                       "target_field": "hostname", "threshold": 3},
    },
    {
        "name": "DNS Tunneling Suspected", "rule_type": "threshold", "severity": "high",
        "description": "10+ long / high-entropy DNS queries from one host within 2 minutes.",
        "group_by": ["source_ip"], "window_seconds": 120, "cooldown_seconds": 900,
        "mitre_tactics": ["Command and Control"], "mitre_techniques": ["T1071.004"],
        "definition": {"conditions": [{"field": "tags", "op": "contains", "value": "dns_tunnel_suspect"}],
                       "count": 10},
    },
    {
        "name": "DNS Exfiltration — High Unique Subdomains", "rule_type": "aggregation", "severity": "high",
        "description": "20+ unique subdomains of one base domain queried by a host within 5 minutes.",
        "group_by": ["source_ip", "normalized.base_domain"], "window_seconds": 300, "cooldown_seconds": 900,
        "mitre_tactics": ["Exfiltration"], "mitre_techniques": ["T1048.003"],
        "definition": {"conditions": [{"field": "event_type", "value": "dns_query"},
                                      {"field": "normalized.query_length", "op": "gte", "value": 30}],
                       "target_field": "normalized.subdomain", "threshold": 20},
    },
    {
        "name": "Phishing to Execution to C2", "rule_type": "sequence", "severity": "critical",
        "description": "On one host: phishing URL/attachment -> suspicious script execution -> C2 traffic "
                       "within 15 minutes.",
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
        "description": "5+ connections to known-malicious / C2 destinations from one host within 5 minutes.",
        "group_by": ["hostname"], "window_seconds": 300, "cooldown_seconds": 900,
        "mitre_tactics": ["Command and Control"], "mitre_techniques": ["T1071.001"],
        "definition": {"conditions": [{"field": "event_type", "value": "c2_beacon"}], "count": 5},
    },
    {
        "name": "Privilege Escalation then Persistence", "rule_type": "sequence", "severity": "high",
        "description": "On one host: privilege escalation followed by a scheduled task / cron job within 10 minutes.",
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
        "description": "3+ failed sudo authentications by the same user within 5 minutes.",
        "group_by": ["username"], "window_seconds": 300, "cooldown_seconds": 900,
        "mitre_tactics": ["Privilege Escalation"], "mitre_techniques": ["T1548.003"],
        "definition": {"conditions": [{"field": "event_type", "value": "sudo_failure"}], "count": 3},
    },
    {
        "name": "New Local Account Created", "rule_type": "threshold", "severity": "medium",
        "description": "A local user account was created (persistence / backdoor account).",
        "group_by": ["hostname", "username"], "window_seconds": 60, "cooldown_seconds": 300,
        "mitre_tactics": ["Persistence"], "mitre_techniques": ["T1136.001"],
        "definition": {"conditions": [{"field": "event_type", "value": "account_created"}], "count": 1},
    },
    {
        "name": "High Severity IDS Alert", "rule_type": "threshold", "severity": "high",
        "description": "Suricata/IDS signature of high or critical severity (deduplicated per source + signature).",
        "group_by": ["source_ip", "normalized.signature_id"], "window_seconds": 60, "cooldown_seconds": 900,
        "mitre_tactics": [], "mitre_techniques": [],
        "definition": {"conditions": [{"field": "event_type", "value": "ids_alert"},
                                      {"field": "severity", "op": "in", "value": ["high", "critical"]}],
                       "count": 1},
    },
    {
        "name": "Credential Dumping Tool", "rule_type": "threshold", "severity": "critical",
        "description": "Mimikatz / LSASS dump pattern observed on an endpoint.",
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
        if not CorrelationRule.objects(name=r["name"]).first():
            CorrelationRule(is_builtin=True, created_by="system", **r).save()
            created += 1
    return created


def seed_all() -> dict[str, int]:
    res = {"users": seed_users(), "rules": seed_rules()}
    log.info("seed.done", **res)
    return res


if __name__ == "__main__":  # python -m app.services.seed
    from app import create_app

    create_app(seed=False)
    print(seed_all())
