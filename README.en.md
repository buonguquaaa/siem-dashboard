# SIEM Dashboard — Real-time Detection & SOC Triage Platform

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3-000000?logo=flask)
![MongoDB](https://img.shields.io/badge/MongoDB-7-47A248?logo=mongodb&logoColor=white)
![Redis](https://img.shields.io/badge/Redis_Streams-7-DC382D?logo=redis&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)
![Docker](https://img.shields.io/badge/Docker_Compose-ready-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/tests-123_passing-brightgreen)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-mapped-E4002B)

> 🇻🇳 [Tiếng Việt](README.md) · Detailed Vietnamese report: [docs/BAO_CAO_DU_AN.md](docs/BAO_CAO_DU_AN.md) · Sample incident report (Vietnamese):
> [SAMPLE_INCIDENT_REPORT.md](SAMPLE_INCIDENT_REPORT.md)

![Overview dashboard](docs/images/02-overview.png)

A self-contained **Security Information and Event Management** system built for SOC Tier 1/2 workflows:
heterogeneous logs are **normalized**, pushed through a **Redis Streams** pipeline, evaluated by a
**correlation engine with three rule types** (threshold · sequence · aggregation), and turned into
**MITRE ATT&CK-mapped alerts** that stream live to a React dashboard over **Server-Sent Events**.
Analysts triage alerts through a full lifecycle and export an **Incident Report** (Markdown / JSON).

It ingests **real log formats** (Linux `auth.log`, Suricata `eve.json`, iptables/UFW) and ships
**four YAML attack playbooks** that replay realistic intrusions through the real pipeline.

| | |
|---|---|
| **Backend** | Python 3.12, Flask 3, MongoEngine (MongoDB 7), redis-py (Redis 7 Streams), Pydantic v2, PyJWT + Argon2id, structlog, gunicorn (gthread) |
| **Frontend** | React 19, TypeScript, Vite, TanStack Query, Zustand, Recharts, CSS Modules |
| **Infra / QA** | Docker Compose (nginx · backend · worker · mongodb · redis), pytest (123 tests, mongomock + fakeredis) |

---

## Architecture

```
 ┌───────────────┐  POST /logs/ingest       ┌───────────────────────────── backend (Flask / gunicorn) ─────────────────────────────┐
 │ Agents / APIs │ ───────────────────────▶ │                                                                                      │
 ├───────────────┤  POST /logs/import-file  │  Normalizer Registry          Severity          MongoDB                Redis Stream   │
 │ auth.log      │ ───────────────────────▶ │  auth · ids(eve.json) ·  ──▶  classifier  ──▶  log_events      ──▶   log_events_stream │
 │ eve.json      │                          │  firewall · endpoint ·        (score +         (indexed,               (XADD, MAXLEN)   │
 │ iptables/UFW  │                          │  dns · proxy · generic         reasons)         normalized)                  │         │
 ├───────────────┤  POST /scenarios/:id/run │        ▲                                                                     │         │
 │ YAML playbooks│ ───▶ Scenario Runner ────┼────────┘ (same ingestion path as production traffic)                         │         │
 └───────────────┘      (bg thread)         └──────────────────────────────────────────────────────────────────────────────┼─────────┘
                                                                                                                           │ XREADGROUP
                                            ┌─────────────────────── worker (python -m app.worker) ────────────────────────▼─────────┐
                                            │  Consumer group "correlation_engine"  ·  XACK after processing  ·  XAUTOCLAIM on start │
                                            │                                                                                        │
                                            │  CorrelationEngine (event-time windows, RLock, cooldown per (rule, group))             │
                                            │    ├─ threshold   : count(events) ≥ N              in window, per group_by              │
                                            │    ├─ sequence    : step₁(×min) → step₂ → … → stepₖ in window, per group_by             │
                                            │    └─ aggregation : |distinct(target_field)| ≥ N   in window, per group_by              │
                                            │  Hot reload: polls siem:rules_version (bumped by rule CRUD) · poison msgs → DLQ stream  │
                                            └───────────────┬────────────────────────────────────────────────────────────────────────┘
                                                            │ Alert (Mongo) + XADD alerts_stream {alert.created | alert.updated}
                                                            ▼
 ┌──────────────────────────── frontend (nginx) ───────────────────────────┐        GET /stream/alerts (SSE, Last-Event-ID resume)
 │ React 19 SPA: Overview · Alerts & Triage · Log Explorer · Rules ·       │ ◀───── ticket-authenticated EventSource, proxy_buffering off
 │ Attack Scenarios   —   live toasts, auto-refreshing queries             │
 └─────────────────────────────────────────────────────────────────────────┘
```

### Design decisions worth calling out

- **Event-time correlation.** Windows and cooldowns use each event's own timestamp, not the wall clock.
  The engine is deterministic and unit-testable, an imported `auth.log` from last month still correlates,
  and the **rule dry-run** is just the same engine replayed over stored events.
- **One ingestion path.** API, file import, playbooks and the dashboard's *own* login events all go through
  `services/ingestion.ingest()` → the correlation engine cannot tell a simulation from production.
- **At-least-once delivery.** Consumer group + `XACK` after processing, `XAUTOCLAIM` of stale pending entries on
  start-up, malformed messages go to `log_events_dlq` instead of blocking the stream.
- **Separate worker process.** Correlation state is in memory, so exactly one consumer owns it (horizontal
  scale-out would partition the stream by group key). The API stays stateless.
- **SSE auth without leaking JWTs.** `EventSource` cannot send headers, so the SPA exchanges its JWT for a
  **60-second, stream-scoped ticket** (`typ=stream`); access tokens are rejected on the stream endpoint.
- **Alert-storm control.** Per-`(rule, group)` cooldown; suppressed hits are counted and exposed in pipeline stats.
- **Explainable severity.** Every event stores `normalized.severity_reasons` (e.g. *"privileged account targeted (root)"*).

---

## Screenshots

| Live alerts & triage | Alert detail: timeline, MITRE, triage |
|---|---|
| ![Alerts](docs/images/03-alerts.png) | ![Alert drawer](docs/images/04-alert-drawer.png) |
| **Attack scenario running — every expected detection fires** | **Rule editor with dry-run test** |
| ![Scenario](docs/images/09-scenario-live.png) | ![Rule test](docs/images/08-rule-editor-test.png) |
| **Log Explorer** | **Import real log files** |
| ![Logs](docs/images/05-logs.png) | ![Import](docs/images/06-import.png) |

---

## Features

### Log ingestion & normalization
- `POST /api/v1/logs/ingest` — single (`log`) or batch (`logs`, ≤ 5 000) JSON objects **or raw lines**.
- `POST /api/v1/logs/import-file` — multipart upload (≤ 20 MB) with format auto-detection:
  **Linux `auth.log`/`secure`** (sshd failed/accepted/invalid user, PAM failures, sudo, su, useradd, passwd),
  **Suricata `eve.json`** (alert, dns, http, tls, flow, anomaly, fileinfo — NDJSON or array),
  **iptables/UFW**, generic **NDJSON**.
- Normalizer registry for `firewall · ids · auth · endpoint · dns · proxy · generic` → common schema
  (`timestamp, source_type, source_ip, dest_ip, source_port, dest_port, hostname, username, event_type, action,
  mitre_tactic, mitre_technique, raw_message, normalized`).
- Built-in enrichment: DNS tunnelling features (label length, Shannon entropy, base domain), Office → shell
  child-process detection, encoded PowerShell, schtasks/cron persistence, SUID abuse, credential dumping,
  IDS signature → MITRE mapping (from rule metadata or keywords).
- Automatic severity (`critical/high/medium/low/info`) with reasons.

### Correlation engine (`backend/app/engine/correlation.py`)
Condition operators: `eq ne in not_in contains not_contains regex startswith endswith gt gte lt lte exists
not_exists in_cidr not_in_cidr`, nested `any` / `all` groups, dotted field paths (`normalized.base_domain`),
list-field matching (`tags`), composite `group_by` (e.g. `["source_ip", "normalized.base_domain"]`).

```jsonc
// sequence: brute force → success → root, same account, 15 min
{ "rule_type": "sequence", "group_by": ["username"], "window_seconds": 900, "cooldown_seconds": 1800,
  "definition": { "steps": [
    { "name": "failed_logins", "min_count": 3,
      "conditions": [{ "field": "event_type", "op": "in", "value": ["login_failure", "invalid_user"] }] },
    { "name": "successful_login", "conditions": [{ "field": "event_type", "value": "login_success" }] },
    { "name": "privilege_escalation", "conditions": [{ "field": "event_type", "value": "privilege_escalation" }] } ] } }
```

**15 default rules** are seeded at start-up: SSH Brute Force, Password Spraying, Port Scan, Brute Force → Successful
Login, Account Takeover → Privilege Escalation, SSH Lateral Movement, DNS Tunneling, DNS Exfiltration (unique
subdomains), Phishing → Execution → C2, C2 Beaconing, Privilege Escalation → Persistence, Repeated sudo Failures,
New Local Account, High-Severity IDS Alert, Credential Dumping.

### Alert lifecycle & SOC triage
`new → acknowledged → investigating → resolved | false_positive` (re-open allowed), enforced server-side,
with status history (actor + timestamp), auto-assignment, analyst notes, the full matched-event timeline and
**Incident Report export** (Markdown/JSON: summary, IOCs, timeline, triage history, notes and MITRE-based
response recommendations). See [`SAMPLE_INCIDENT_REPORT.md`](SAMPLE_INCIDENT_REPORT.md).

### Attack scenario playbooks (`backend/scenarios/*.yml`)
| Playbook | Chain | Expected detections |
|---|---|---|
| `brute_force_lateral` | T1046 → T1110.003 → T1110.001 → T1078 → T1548.003 → T1021.004 | 6 rules |
| `dns_tunneling_exfil` | T1071.004 → T1048.003 (+ Suricata alert) | 3 rules |
| `phishing_c2` | T1566 → T1059.001 → T1033 → T1071.001 (+ Suricata alert) | 3 rules |
| `privilege_escalation` | T1548.003 → T1548.001 → T1136.001 → T1053.003 | 3 rules |

Templating: `{{var}}`, `{{i}}`, `{{item}}`, `{{syslog_ts}}`, `{{rand:a-b}}`, `{{hex:n}}`, `{{choice:a,b}}`; random
attacker IPs come from RFC 5737 documentation ranges. Runs are asynchronous, cancellable, speed-adjustable (0.1–20×).

### Dashboard
- **Overview** — KPIs (total events, open alerts, critical/high open, active rules, **MTTA**), stacked severity
  timeline, alert severity donut, top attacker IPs, MITRE tactic summary, triage queue.
- **Alerts & Triage** — SSE-driven live table + toasts, status/severity filters, detail drawer with timeline,
  notes, transitions and report export.
- **Log Explorer** — filters (source, severity, IP, user, host, keyword, time range), raw payload viewer,
  drag-and-drop file import.
- **Correlation Rules** — enable/disable, visual editor for all 3 types (+ raw JSON mode), **Test Rule** dry-run
  on saved rules *and unsaved drafts*.
- **Attack Scenarios** — MITRE kill-chain cards, run/stop, live progress and an "expected detections" checklist.
- Sidebar pipeline health: SSE state, worker heartbeat, stream length, consumer lag, DLQ size.

### Security of the platform itself
Argon2id password hashing (with transparent rehash), JWT with `iss`/`typ`/`exp` validation, RBAC (`admin` manages
rules, `analyst` triages), login lockout (5 failures / 5 min per IP+email via Redis), failed dashboard logins are
**ingested into the SIEM itself**, constant-time behaviour for unknown users, Pydantic validation of every request
body (regex and CIDR in rules are compiled/validated), ReDoS-bounded regex length, upload size limits, security
headers + CSP in nginx, non-root container user, JWT secret required by Compose, token kept in `sessionStorage`.

---

## Quick start (Docker)

```powershell
copy .env.example .env      # then set SIEM_JWT_SECRET to a long random string
docker compose up -d --build
```

Open **http://localhost:8080** and sign in with a demo account:

| Role | Email | Password |
|---|---|---|
| Tier-1 analyst | `analyst@siem.local` | `Analyst@12345` |
| SOC admin | `admin@siem.local` | `Admin@12345` |

(Change them with `SEED_ADMIN_PASSWORD` / `SEED_ANALYST_PASSWORD` before exposing the stack anywhere.)

Run the backend test suite in a container:

```powershell
docker compose --profile test run --rm tests
```

### Local development

```powershell
# backend (needs MongoDB + Redis, e.g. `docker compose up -d mongodb redis` with ports published)
cd backend; python -m venv .venv; .venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest                       # 123 tests, no external services needed
$env:RUN_EMBEDDED_WORKER="true"; .venv\Scripts\flask --app wsgi run
# frontend
cd frontend; npm install; npm run dev                # http://localhost:5173, proxies /api to :5000
```

---

## 5-minute demo script (for interviews)

1. **Overview** is empty → go to **Attack Scenarios**, click **Run simulation** on *SSH Brute Force → Lateral Movement*.
2. Watch toasts pop in and the checklist tick: Port Scan → Password Spraying → SSH Brute Force →
   Brute Force → Successful Login → Account Takeover → Privilege Escalation → SSH Lateral Movement.
3. Open **Alerts & Triage**, click *Account Takeover then Privilege Escalation*: walk through the 10-event timeline
   (8 failures → accepted password → `sudo` to root), the MITRE chips and the entity (`username=deploy`).
4. **Acknowledge → Investigating**, add a note, **Resolve**, then **⇩ Report .md** — the generated report is
   what a Tier-1 analyst hands to Tier-2.
5. **Log Explorer → Import log file** → `backend/sample_logs/auth.log` (year 2026) and `eve.json`: historical
   events still correlate (event-time engine).
6. **Correlation Rules** → edit *SSH Brute Force*, change count to 5 and press **Run test**: dry-run shows how many
   alerts the change would have produced, before saving. Save → the worker hot-reloads it.

---

## API (v1)

All endpoints are under `/api/v1`, JSON, `Authorization: Bearer <jwt>` unless noted. Errors use
`{"error": {"code", "message", "details"}}`.

| Method & path | Description |
|---|---|
| `POST /auth/register` · `POST /auth/login` · `GET /auth/me` | Auth (login is public; register returns 403 unless `ALLOW_REGISTRATION=true`) |
| `POST /stream/ticket` | 60 s ticket for SSE |
| `GET /stream/alerts?ticket=` | **SSE** — `alert.created`, `alert.updated`; honours `Last-Event-ID` |
| `POST /logs/ingest` | `{source_type, log}` or `{source_type, logs:[…]}` (objects or raw lines) |
| `POST /logs/import-file` | multipart `file`, `format=auto|auth_log|eve_json|iptables|ndjson`, `year` |
| `GET /logs` · `GET /logs/:id` · `GET /logs/facets` | Search (`q, source_type, severity, source_ip, dest_ip, username, hostname, event_type, start, end, page, page_size`) |
| `GET /rules` · `GET /rules/:id` | List / read rules |
| `POST /rules` · `PATCH /rules/:id` · `DELETE /rules/:id` · `POST /rules/:id/toggle` | CRUD (**admin**) |
| `POST /rules/:id/test` · `POST /rules/draft/test` | Dry-run `{lookback_hours, max_events, ignore_cooldown, draft?}` |
| `GET /alerts` | Filter `status` (`open` shortcut), `severity`, `rule_id`, `q` |
| `GET /alerts/:id` · `GET /alerts/:id/events` | Detail (+ `allowed_transitions`) / matched events |
| `POST /alerts/:id/status` · `POST /alerts/:id/notes` · `POST /alerts/:id/assign` | Triage |
| `GET /alerts/:id/report?format=markdown|json` | Incident report download |
| `GET /dashboard/summary?range=1h|6h|24h|7d` | Overview aggregations |
| `GET /scenarios` · `GET /scenarios/:id` · `POST /scenarios/:id/run` | Playbooks (`{speed, variables}`) |
| `GET /scenarios/runs` · `GET /scenarios/runs/:id` · `POST /scenarios/runs/:id/cancel` | Run tracking |
| `GET /pipeline/status` | Stream length, consumer lag, DLQ, worker heartbeat |
| `GET /health` | Public liveness/readiness (Mongo + Redis) |

### Data model (MongoDB)
`users` (email, username, argon2 hash, role) · `log_events` (normalized schema + `normalized` dict + `raw`,
indexed on timestamp/source/severity/source_ip/username/event_type) · `correlation_rules` (type, group_by, window,
cooldown, MITRE, `definition`, trigger stats) · `alerts` (rule ref, severity, status, MITRE, group, matched event ids,
notes, status history) · `scenario_runs` (progress, variables, status).

---

## Project structure

```
backend/
  app/
    engine/        normalizer.py · parsers.py (auth.log, eve.json, iptables) · severity.py · correlation.py · streaming.py
    services/      ingestion · alerts · report · dashboard · rules (dry-run, hot reload) · scenarios · seed
    controllers/   auth · logs · rules · alerts · dashboard · stream (SSE) · scenarios · health
    models/        User · LogEvent · CorrelationRule · Alert · ScenarioRun
    schemas/       Pydantic v2 request models (rule definitions validated per type)
    worker.py      Redis Streams consumer → CorrelationEngine → Alerts
  scenarios/       4 MITRE ATT&CK YAML playbooks
  sample_logs/     auth.log, eve.json for the import demo
  tests/           engine, normalizer, streaming, API, end-to-end playbook tests
frontend/
  src/api · store (Zustand) · hooks/useAlertStream.ts (SSE) · components · pages
docker-compose.yml · SAMPLE_INCIDENT_REPORT.md
```

## Testing

`backend/tests` — **123 tests**: every operator and window/cooldown/ordering edge case of the three rule types
(incl. out-of-order events, sliding sequence start, rule hot-reload, a 4-thread concurrency test), parsers for real
`auth.log`/`eve.json`/UFW lines, Redis Streams ack/reclaim, all API endpoints, RBAC and lockout, and an end-to-end test
per playbook asserting that **every expected rule fires** through ingest → stream → worker → alert.

The Docker stack was verified end-to-end through nginx: all four playbooks raised all 15 expected alerts, each was
delivered over SSE, consumer lag 0, DLQ empty.

**A real bug found by running on real infrastructure:** redis-py 8's default socket timeout was shorter than the
SSE endpoint's 15 s blocking `XREAD`, so healthy streams were cut and browsers kept reconnecting (fakeredis-based
tests could not see it). Fix: explicit `socket_timeout` above every blocking call, SSE retries transient Redis
errors without dropping the client, plus a regression test that fails on the old code.

## Limitations & next steps
- Re-running the same playbook within a rule's cooldown produces no new alerts for the same entities (by design —
  deduplication). `docker compose restart worker` resets in-memory state for a fresh demo.
- Correlation state lives in one worker process (restart loses open windows; alerts are persisted). Next: snapshot
  state to Redis and partition the stream by group key for horizontal scaling.
- Sigma rule import, GeoIP/threat-intel enrichment of IOCs, case management (grouping alerts into incidents),
  retention via MongoDB TTL indexes, OIDC/SSO.
