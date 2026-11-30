# Incident Report — Account Takeover then Privilege Escalation

> Generated 2026-11-29T18:23:48.290945+00:00 by SIEM Dashboard · Alert ID `6b0c6dae690eee70d819fa30`

## 1. Summary

| Field | Value |
|---|---|
| Severity | **CRITICAL** |
| Status | resolved |
| Detection rule | Account Takeover then Privilege Escalation (sequence) |
| Grouped by | `username` = `deploy` |
| Matched events | 10 |
| First / last event | 2026-11-29T18:23:41+00:00 → 2026-11-29T18:23:42+00:00 |
| Assignee | tier1_analyst |
| MITRE tactics | Credential Access, Privilege Escalation |
| MITRE techniques | T1110, T1078, T1548.003 |

**Detection logic:** Sequence completed for username=deploy: failed_logins(8) -> successful_login(1) -> privilege_escalation(1) in 1s

**Rule description:** Same account: 3+ failures -> success -> root via sudo/su within 15 minutes.

## 2. Indicators of Compromise

- **Source IPs:** `203.0.113.10`
- **Usernames:** `deploy`
- **Hosts:** `web01`

## 3. Event Timeline

| # | Timestamp (UTC) | Source | Event | Severity | Src IP | User | Host | Message |
|---|---|---|---|---|---|---|---|---|
| 1 | 2026-11-29T18:23:41+00:00 | auth | login_failure | low | 203.0.113.10 | deploy | web01 | Nov 29 18:23:41 web01 sshd[3897]: Failed password for deploy from 203.0.113.10 port 54775 ssh2 |
| 2 | 2026-11-29T18:23:41+00:00 | auth | login_failure | low | 203.0.113.10 | deploy | web01 | Nov 29 18:23:41 web01 sshd[3974]: Failed password for deploy from 203.0.113.10 port 40510 ssh2 |
| 3 | 2026-11-29T18:23:41+00:00 | auth | login_failure | low | 203.0.113.10 | deploy | web01 | Nov 29 18:23:41 web01 sshd[8194]: Failed password for deploy from 203.0.113.10 port 43277 ssh2 |
| 4 | 2026-11-29T18:23:42+00:00 | auth | login_failure | low | 203.0.113.10 | deploy | web01 | Nov 29 18:23:42 web01 sshd[3135]: Failed password for deploy from 203.0.113.10 port 57393 ssh2 |
| 5 | 2026-11-29T18:23:42+00:00 | auth | login_failure | low | 203.0.113.10 | deploy | web01 | Nov 29 18:23:42 web01 sshd[4386]: Failed password for deploy from 203.0.113.10 port 50802 ssh2 |
| 6 | 2026-11-29T18:23:42+00:00 | auth | login_failure | low | 203.0.113.10 | deploy | web01 | Nov 29 18:23:42 web01 sshd[5988]: Failed password for deploy from 203.0.113.10 port 48602 ssh2 |
| 7 | 2026-11-29T18:23:42+00:00 | auth | login_failure | low | 203.0.113.10 | deploy | web01 | Nov 29 18:23:42 web01 sshd[5070]: Failed password for deploy from 203.0.113.10 port 34145 ssh2 |
| 8 | 2026-11-29T18:23:42+00:00 | auth | login_failure | low | 203.0.113.10 | deploy | web01 | Nov 29 18:23:42 web01 sshd[2812]: Failed password for deploy from 203.0.113.10 port 56780 ssh2 |
| 9 | 2026-11-29T18:23:42+00:00 | auth | login_success | info | 203.0.113.10 | deploy | web01 | Nov 29 18:23:42 web01 sshd[5828]: Accepted password for deploy from 203.0.113.10 port 56742 ssh2 |
| 10 | 2026-11-29T18:23:42+00:00 | auth | privilege_escalation | high | - | deploy | web01 | Nov 29 18:23:42 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash |

## 4. Triage History

- 2026-11-29T18:23:42.332000+00:00 — **∅ → new** by correlation-engine
- 2026-11-29T18:23:48.234000+00:00 — **new → acknowledged** by tier1_analyst
- 2026-11-29T18:23:48.251000+00:00 — **acknowledged → investigating** by tier1_analyst
- 2026-11-29T18:23:48.276000+00:00 — **investigating → resolved** by tier1_analyst

## 5. Analyst Notes

- **tier1_analyst** (2026-11-29T18:23:48.263000+00:00): Confirmed: deploy password guessed from 203.0.113.x; root shell obtained. Escalated to Tier 2, host isolated.
- **tier1_analyst** (2026-11-29T18:23:48.276000+00:00): Credentials rotated, attacker IP blocked, sudoers reviewed.

## 6. Recommended Response Actions

1. Block the attacking source IP(s) at the perimeter firewall / fail2ban.
2. Force a password reset for targeted accounts and verify MFA is enforced.
3. Disable SSH password authentication where possible (keys + MFA only).
4. Treat the account as compromised: revoke sessions, rotate credentials and API keys.
5. Review all activity of the account since first successful login.
6. Review `/etc/sudoers` and sudo logs; remove unexpected SUID binaries (`find / -perm -4000`).

---
_Classification: TLP:AMBER — internal use by the SOC team._
