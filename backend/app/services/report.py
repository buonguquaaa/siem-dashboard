"""Incident Report generation (Markdown / JSON) for a single alert."""
from __future__ import annotations

from collections import Counter
from typing import Any

from app.engine.timeutil import utcnow
from app.models import Alert, CorrelationRule

from .alerts import matched_events

# Recommended containment / remediation per MITRE technique (prefix match).
RESPONSE_PLAYBOOK: dict[str, list[str]] = {
    "T1110": ["Block the attacking source IP(s) at the perimeter firewall / fail2ban.",
              "Force a password reset for targeted accounts and verify MFA is enforced.",
              "Disable SSH password authentication where possible (keys + MFA only)."],
    "T1078": ["Treat the account as compromised: revoke sessions, rotate credentials and API keys.",
              "Review all activity of the account since first successful login."],
    "T1021": ["Audit `~/.ssh/authorized_keys` and SSH known_hosts on every host the account touched.",
              "Isolate hosts reached via lateral movement until triaged."],
    "T1071.004": ["Sinkhole / block the tunneling domain at the internal DNS resolver.",
                  "Isolate the source host and capture memory for the tunneling client."],
    "T1071": ["Block the C2 domains/IPs at proxy and firewall.", "Isolate the beaconing host (EDR network containment)."],
    "T1048": ["Estimate volume of exfiltrated data from DNS/proxy logs.",
              "Engage data-protection / legal for breach-notification assessment."],
    "T1566": ["Purge the phishing email from all mailboxes and block sender/URL.",
              "Reset credentials of users who clicked; brief them (security awareness)."],
    "T1059": ["Collect the process tree and command line; hunt for the same hash/command across endpoints.",
              "Enable PowerShell ScriptBlock logging if not already enabled."],
    "T1548": ["Review `/etc/sudoers` and sudo logs; remove unexpected SUID binaries (`find / -perm -4000`)."],
    "T1053": ["Remove malicious scheduled tasks / cron entries and look for the payload they execute."],
    "T1136": ["Disable and investigate the newly created account; check who created it."],
    "T1046": ["Validate which scanned services are exposed; block the scanner and review follow-up activity."],
    "T1003": ["Assume all credentials on the host are compromised: rotate them; isolate the host."],
}


def _recommendations(techniques: list[str]) -> list[str]:
    recs: list[str] = []
    for tech in techniques:
        for prefix in sorted(RESPONSE_PLAYBOOK, key=len, reverse=True):
            if tech.startswith(prefix):
                recs.extend(r for r in RESPONSE_PLAYBOOK[prefix] if r not in recs)
                break
    if not recs:
        recs.append("Validate the alert against the raw events and escalate to Tier 2 if confirmed.")
    return recs


def _iocs(events: list[dict[str, Any]]) -> dict[str, list[str]]:
    def top(key: str) -> list[str]:
        c = Counter(e.get(key) for e in events if e.get(key))
        return [v for v, _ in c.most_common(20)]

    domains = Counter(
        (e.get("normalized") or {}).get(k) for e in events for k in ("base_domain", "domain") if
        (e.get("normalized") or {}).get(k)
    )
    return {
        "source_ips": top("source_ip"),
        "dest_ips": top("dest_ip"),
        "usernames": top("username"),
        "hostnames": top("hostname"),
        "domains": [d for d, _ in domains.most_common(20)],
    }


def build_report(alert: Alert) -> dict[str, Any]:
    events = matched_events(alert)
    rule = None
    try:
        rule = CorrelationRule.objects(id=alert.rule_id).first()
    except Exception:
        rule = None
    sev_counts = Counter(e["severity"] for e in events)
    return {
        "report_generated_at": utcnow().isoformat(),
        "alert": alert.to_dict(),
        "rule": rule.to_dict() if rule else None,
        "event_severity_breakdown": dict(sev_counts),
        "iocs": _iocs(events),
        "recommendations": _recommendations(list(alert.mitre_techniques or [])),
        "timeline": events,
    }


def _md_escape(v: Any) -> str:
    return str(v if v is not None else "-").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    a = report["alert"]
    rule = report.get("rule") or {}
    iocs = report["iocs"]
    lines = [
        f"# Incident Report — {a['rule_name']}",
        "",
        f"> Generated {report['report_generated_at']} by SIEM Dashboard · Alert ID `{a['id']}`",
        "",
        "## 1. Summary",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Severity | **{a['severity'].upper()}** |",
        f"| Status | {a['status']} |",
        f"| Detection rule | {_md_escape(a['rule_name'])} ({a.get('rule_type') or '-'}) |",
        f"| Grouped by | `{'+'.join(a.get('group_by') or [])}` = `{_md_escape(a.get('group_value'))}` |",
        f"| Matched events | {a['event_count']} |",
        f"| First / last event | {a.get('first_event_at')} → {a.get('last_event_at')} |",
        f"| Assignee | {a.get('assignee') or 'unassigned'} |",
        f"| MITRE tactics | {', '.join(a['mitre_tactics']) or '-'} |",
        f"| MITRE techniques | {', '.join(a['mitre_techniques']) or '-'} |",
        "",
        f"**Detection logic:** {_md_escape(a.get('summary'))}",
        "",
    ]
    if rule.get("description"):
        lines += [f"**Rule description:** {rule['description']}", ""]
    lines += ["## 2. Indicators of Compromise", ""]
    for label, key in (("Source IPs", "source_ips"), ("Destination IPs", "dest_ips"), ("Usernames", "usernames"),
                       ("Hosts", "hostnames"), ("Domains", "domains")):
        if iocs.get(key):
            lines.append(f"- **{label}:** " + ", ".join(f"`{v}`" for v in iocs[key]))
    lines += ["", "## 3. Event Timeline", "",
              "| # | Timestamp (UTC) | Source | Event | Severity | Src IP | User | Host | Message |",
              "|---|---|---|---|---|---|---|---|---|"]
    for i, e in enumerate(report["timeline"][:200], 1):
        msg = (e.get("raw_message") or "")[:140]
        lines.append(
            f"| {i} | {e['timestamp']} | {e['source_type']} | {e['event_type']} | {e['severity']} | "
            f"{_md_escape(e.get('source_ip'))} | {_md_escape(e.get('username'))} | {_md_escape(e.get('hostname'))} | "
            f"{_md_escape(msg)} |"
        )
    if len(report["timeline"]) > 200:
        lines.append(f"\n_… {len(report['timeline']) - 200} more events in the JSON export._")
    lines += ["", "## 4. Triage History", ""]
    for h in a.get("status_history", []):
        lines.append(f"- {h['at']} — **{h['from'] or '∅'} → {h['to']}** by {h['actor']}")
    lines += ["", "## 5. Analyst Notes", ""]
    notes = a.get("analyst_notes") or []
    lines += [f"- **{n['author']}** ({n['created_at']}): {n['text']}" for n in notes] or ["_No notes recorded._"]
    lines += ["", "## 6. Recommended Response Actions", ""]
    lines += [f"{i}. {r}" for i, r in enumerate(report["recommendations"], 1)]
    lines += ["", "---", "_Classification: TLP:AMBER — internal use by the SOC team._", ""]
    return "\n".join(lines)
