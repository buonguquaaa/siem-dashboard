# BÁO CÁO DỰ ÁN — SIEM DASHBOARD
### Hệ thống giám sát an ninh, tương quan sự kiện thời gian thực & quy trình xử lý sự cố SOC

> **Mục đích tài liệu:** giải thích dự án từ gốc đến ngọn để bạn (1) hiểu từng dòng thiết kế, (2) demo được, và
> (3) trả lời tự tin khi nhà tuyển dụng hỏi sâu. Đọc theo thứ tự: phần 1–2 là kiến thức nền, 3–8 là kỹ thuật,
> 9–10 là cách dùng & demo, 11–13 là chuẩn bị phỏng vấn.

| | |
|---|---|
| **Vị trí ứng tuyển** | SOC Intern / SOC Analyst Tier 1 |
| **Loại dự án** | Cá nhân, full-stack, triển khai bằng Docker |
| **Quy mô code** | ~4.150 dòng Python (backend) · ~3.100 dòng TypeScript/CSS (frontend) · ~1.050 dòng test · 4 playbook YAML |
| **Kiểm thử** | 122 test tự động (pytest) + kiểm thử end-to-end trên Docker |
| **Công nghệ** | Python 3.12 · Flask · MongoDB · Redis Streams · React 19 · TypeScript · Docker Compose · nginx |

![Overview](images/02-overview.png)

---

## Mục lục
1. [SIEM là gì và vì sao SOC cần nó](#1-siem-là-gì-và-vì-sao-soc-cần-nó)
2. [Mục tiêu & phạm vi dự án](#2-mục-tiêu--phạm-vi-dự-án)
3. [Kiến trúc tổng thể](#3-kiến-trúc-tổng-thể)
4. [Hành trình của một dòng log (ví dụ cụ thể)](#4-hành-trình-của-một-dòng-log)
5. [Phân tích từng thành phần](#5-phân-tích-từng-thành-phần)
6. [Cấu trúc mã nguồn](#6-cấu-trúc-mã-nguồn)
7. [Bảo mật của chính hệ thống](#7-bảo-mật-của-chính-hệ-thống)
8. [Kiểm thử & một lỗi thật đã tìm ra](#8-kiểm-thử--một-lỗi-thật-đã-tìm-ra)
9. [Cài đặt & hướng dẫn sử dụng](#9-cài-đặt--hướng-dẫn-sử-dụng)
10. [Kịch bản demo 5 phút](#10-kịch-bản-demo-5-phút)
11. [Hạn chế & hướng phát triển](#11-hạn-chế--hướng-phát-triển)
12. [Câu hỏi phỏng vấn thường gặp](#12-câu-hỏi-phỏng-vấn-thường-gặp)
13. [Bảng thuật ngữ](#13-bảng-thuật-ngữ)

---

## 1. SIEM là gì và vì sao SOC cần nó

**SOC (Security Operations Center)** là đội giám sát an ninh 24/7. Analyst **Tier 1** nhận cảnh báo, phân loại
(*triage*): thật hay giả, mức độ, cần leo thang không. **Tier 2** điều tra sâu và xử lý.

Vấn đề: mỗi ngày một doanh nghiệp sinh ra hàng triệu dòng log từ firewall, máy chủ Linux, IDS, máy trạm, DNS,
proxy… Mỗi nguồn một định dạng khác nhau, và **một dòng log riêng lẻ hầu như không nói lên điều gì**:

- 1 lần đăng nhập SSH sai → bình thường (gõ nhầm mật khẩu).
- 15 lần sai trong 2 phút từ cùng một IP → **brute force**.
- 15 lần sai → 1 lần **đúng** → `sudo` lên root → **tài khoản đã bị chiếm**, mức Critical.

**SIEM (Security Information and Event Management)** giải quyết bài toán đó qua 4 bước:

| Bước | Ý nghĩa | Trong dự án này |
|---|---|---|
| **Thu thập** (Collect) | Nhận log từ mọi nguồn | API ingest, import file, playbook |
| **Chuẩn hóa** (Normalize) | Đưa mọi định dạng về một lược đồ chung | `normalizer.py`, `parsers.py` |
| **Tương quan** (Correlate) | Nối nhiều sự kiện thành một câu chuyện tấn công | `correlation.py` (3 loại rule) |
| **Cảnh báo & xử lý** (Alert & Respond) | Đưa cho analyst, quản lý vòng đời, báo cáo | Alert, SSE, Triage, Incident Report |

**MITRE ATT&CK** là "từ điển" chuẩn quốc tế về hành vi tấn công: *Tactic* = mục tiêu của kẻ tấn công (ví dụ
*Credential Access* – lấy thông tin đăng nhập), *Technique* = cách làm cụ thể (ví dụ `T1110.001` – đoán mật khẩu).
Mọi cảnh báo trong hệ thống đều gắn mã ATT&CK để analyst biết ngay kẻ tấn công đang ở giai đoạn nào.

---

## 2. Mục tiêu & phạm vi dự án

Xây một SIEM thu nhỏ nhưng **đúng kiến trúc thật**, phục vụ nghiệp vụ SOC Tier 1/2:

1. Nạp log **định dạng thật**: Linux `auth.log`, Suricata `eve.json`, iptables/UFW, JSON.
2. Chuẩn hóa về một schema chung, tự phân loại mức độ nghiêm trọng.
3. Pipeline bất đồng bộ bằng **Redis Streams** (giống Kafka thu nhỏ).
4. **Correlation Engine** với 3 loại rule: *threshold*, *sequence*, *aggregation*.
5. Cảnh báo **real-time** lên dashboard bằng **SSE**.
6. Quy trình **triage** đầy đủ + **xuất báo cáo sự cố**.
7. **4 kịch bản tấn công** theo MITRE ATT&CK để demo và kiểm thử phát hiện.

---

## 3. Kiến trúc tổng thể

```
   NGUỒN LOG                       BACKEND (Flask)                              LƯU TRỮ
 ┌────────────┐   HTTP    ┌──────────────────────────────────────┐     ┌──────────────────┐
 │ API / agent│ ────────▶ │ 1. Normalizer (theo source_type)     │     │ MongoDB          │
 │ auth.log   │           │ 2. Severity classifier               │ ──▶ │  log_events      │
 │ eve.json   │           │ 3. Lưu MongoDB                       │     │  alerts, rules…  │
 │ Playbook   │           │ 4. XADD vào Redis Stream             │     └──────────────────┘
 └────────────┘           └──────────────────┬───────────────────┘
                                             │  log_events_stream (Redis)
                                             ▼
                          ┌──────────────────────────────────────┐
                          │ WORKER (tiến trình riêng)            │
                          │  XREADGROUP → CorrelationEngine      │
                          │  → tạo Alert → XADD alerts_stream    │
                          │  → XACK (xác nhận đã xử lý)          │
                          └──────────────────┬───────────────────┘
                                             │  alerts_stream (Redis)
                                             ▼
 ┌──────────────────────────────┐   SSE   ┌──────────────────────────────────────┐
 │ FRONTEND React (qua nginx)   │ ◀────── │ GET /api/v1/stream/alerts            │
 │ Overview · Alerts · Logs ·   │         │ (đẩy alert mới về trình duyệt ngay)  │
 │ Rules · Scenarios            │         └──────────────────────────────────────┘
 └──────────────────────────────┘
```

**5 container** trong Docker Compose:

| Container | Vai trò |
|---|---|
| `frontend` | nginx phục vụ React build + reverse proxy `/api` (tắt buffering cho SSE) |
| `backend` | Flask API chạy bằng gunicorn (gthread – mỗi kết nối SSE giữ một thread) |
| `worker` | Tiến trình correlation, đọc Redis Stream theo consumer group |
| `mongodb` | Lưu log, rule, alert, user, lần chạy scenario |
| `redis` | Redis Streams (pipeline), khóa đăng nhập sai, tín hiệu reload rule, heartbeat worker |

### Vì sao chọn các công nghệ này?

| Lựa chọn | Lý do |
|---|---|
| **MongoDB** | Log mỗi nguồn có cấu trúc khác nhau → document DB linh hoạt; trường chung vẫn được index |
| **Redis Streams** thay vì gọi hàm trực tiếp | Tách *nhận log* khỏi *phân tích*: API trả lời nhanh, worker chết thì message vẫn còn chờ xử lý lại |
| **Consumer Group + ACK** | Đảm bảo *at-least-once*: chỉ xác nhận sau khi xử lý xong, crash không mất sự kiện |
| **SSE** thay vì WebSocket | Dữ liệu chỉ chảy một chiều server → client; SSE đơn giản, tự reconnect, đi qua proxy dễ |
| **Worker tách riêng** | Trạng thái correlation nằm trong RAM, chỉ một tiến trình sở hữu → không bị chia đôi trạng thái |
| **Pydantic v2** | Kiểm tra mọi request (kể cả regex/CIDR trong rule) trước khi chạm DB |

---

## 4. Hành trình của một dòng log

Ví dụ dòng log SSH thật:

```
Mar  5 10:22:09 web01 sshd[2211]: Failed password for root from 203.0.113.7 port 51130 ssh2
```

**Bước 1 – Parser** (`parsers.py`): regex tách tiền tố syslog (thời gian, host `web01`, tiến trình `sshd`) rồi
nhận diện thân message → `event_type = login_failure`, `username = root`, `source_ip = 203.0.113.7`, `dest_port = 22`.

**Bước 2 – Normalizer** (`normalizer.py`): tạo `NormalizedEvent` theo schema chung, gắn MITRE mặc định cho
`login_failure` → *Credential Access / T1110*.

**Bước 3 – Severity** (`severity.py`): điểm gốc của `login_failure` = *low*, nhưng tài khoản bị nhắm là `root`
(tài khoản đặc quyền) → nâng lên **medium**, lưu lý do vào `normalized.severity_reasons` để analyst hiểu vì sao.

**Bước 4 – Lưu & phát**: ghi MongoDB, `XADD` vào `log_events_stream`.

**Bước 5 – Worker**: đọc message, đưa vào engine. Rule *SSH Brute Force* (threshold ≥10 lần / 120 giây theo
`source_ip`) cộng đếm cho nhóm `203.0.113.7`. Đến lần thứ 10 → **tạo Alert**, bật cooldown 10 phút cho cặp
(rule, IP) để không spam.

**Bước 6 – SSE**: alert được `XADD` vào `alerts_stream`; endpoint SSE đang chờ (`XREAD BLOCK`) nhận được và
đẩy ngay về trình duyệt → toast hiện lên, bảng Alerts tự cập nhật.

---

## 5. Phân tích từng thành phần

### 5.1 Normalizer Registry
Mỗi `source_type` có một hàm chuẩn hóa riêng, đăng ký bằng decorator `@register("auth")`. Thêm nguồn mới chỉ cần
viết một hàm — không sửa code cũ (nguyên lý Open/Closed).

| Nguồn | Hiểu được gì |
|---|---|
| `auth` | sshd: failed/accepted/invalid user, PAM failure, max attempts · sudo (thành công/thất bại, lên root) · su · useradd · đổi mật khẩu |
| `ids` | Suricata eve.json: alert (signature, priority, metadata MITRE), dns, http, tls, flow, anomaly |
| `firewall` | JSON hoặc dòng iptables/UFW `SRC= DST= DPT=`, chuẩn hóa allow/deny |
| `endpoint` | Office sinh ra shell (dấu hiệu macro độc), PowerShell `-enc`, schtasks/cron, mimikatz, SUID, lệnh trinh sát |
| `dns` | Tính độ dài nhãn, **entropy Shannon** của subdomain → phát hiện DNS tunneling |
| `proxy` | Tách domain, phân loại phishing/malicious, upload dung lượng lớn |
| `generic` | Ánh xạ alias (`src`, `src_ip`, `client_ip` → `source_ip`…) |

> **Entropy Shannon** đo độ "ngẫu nhiên" của chuỗi. `www.google.com` có entropy thấp; dữ liệu bị mã hóa hex để
> lén gửi qua DNS (`6a6f686e2e646f65…`) có entropy cao và nhãn rất dài → đánh dấu `dns_tunnel_suspect`.

### 5.2 Correlation Engine — trái tim của dự án

Mỗi rule có: điều kiện lọc, `group_by` (gom theo IP/user/host…), `window_seconds` (cửa sổ thời gian),
`cooldown_seconds` (chống spam). Toán tử hỗ trợ: `eq, ne, in, not_in, contains, regex, startswith, endswith,
gt/gte/lt/lte, exists, in_cidr, not_in_cidr` và nhóm lồng `any`/`all`.

**(a) Threshold — đếm số lần**
```
Rule: SSH Brute Force — login_failure ≥ 10 lần / 120s / cùng source_ip
IP 203.0.113.7:  ✗ ✗ ✗ ✗ ✗ ✗ ✗ ✗ ✗ ✗  → lần thứ 10 trong 120s → 🚨 ALERT
```

**(b) Sequence — chuỗi theo đúng thứ tự**
```
Rule: Account Takeover → Privilege Escalation (theo username, 15 phút)
deploy:  ✗ ✗ ✗ (≥3 lần sai)  →  ✓ đăng nhập thành công  →  sudo lên root  → 🚨 CRITICAL
```
Đúng thứ tự mới nổ; đảo thứ tự (sudo trước, đăng nhập sau) thì không. Bước đầu dùng **cửa sổ trượt**: các lần
sai quá cũ bị loại dần thay vì reset cả chuỗi.

**(c) Aggregation — đếm giá trị KHÁC NHAU**
```
Rule: Port Scan — 1 IP chạm ≥ 15 cổng khác nhau / 60s
198.51.100.23 → 21, 22, 23, 25, 80, 110, 135, … (15 cổng khác nhau) → 🚨 ALERT
(Gõ 100 lần vào cổng 22 thì KHÔNG tính — vì chỉ có 1 giá trị khác nhau)
```
Cùng cơ chế phát hiện *Password Spraying* (1 IP thử ≥8 username khác nhau) và *Lateral Movement* (1 user đăng nhập
≥3 máy nội bộ khác nhau).

**Quyết định thiết kế quan trọng — dùng thời gian của sự kiện (event time):**
cửa sổ và cooldown tính theo `timestamp` trong log, không theo đồng hồ máy chủ. Nhờ vậy:
- import file `auth.log` của tháng trước **vẫn phát hiện được tấn công**;
- engine cho kết quả xác định → test dễ;
- **Rule Dry-run** chỉ là chạy lại chính engine đó trên log đã lưu, không tạo alert thật.

**An toàn đa luồng & bộ nhớ:** toàn bộ trạng thái được bảo vệ bằng `RLock` (có test 4 luồng × 250 sự kiện);
mỗi khóa giới hạn 5.000 sự kiện; khóa không hoạt động được dọn định kỳ; một rule lỗi không làm dừng các rule khác.

**15 rule mặc định** được seed khi khởi động: SSH Brute Force, Password Spraying, Port Scan, Brute Force → Login
thành công, Account Takeover → Privilege Escalation, SSH Lateral Movement, DNS Tunneling, DNS Exfiltration,
Phishing → Execution → C2, C2 Beaconing, Privilege Escalation → Persistence, sudo thất bại nhiều lần, tạo tài khoản
mới, IDS mức cao, Credential Dumping.

### 5.3 Pipeline Redis Streams & Worker
- API `XADD` sự kiện vào `log_events_stream` (giới hạn độ dài `MAXLEN` để không tràn RAM).
- Worker đọc bằng `XREADGROUP` trong consumer group `correlation_engine`, chỉ `XACK` **sau khi** xử lý xong.
- Khi khởi động, worker `XAUTOCLAIM` các message bị bỏ dở của lần crash trước.
- Message hỏng được chuyển sang **DLQ** (`log_events_dlq`) thay vì chặn cả pipeline.
- Sửa rule trên giao diện → tăng bộ đếm `siem:rules_version` → worker tự nạp lại trong vài giây (**hot reload**).
- Worker ghi **heartbeat** vào Redis mỗi 5 giây → sidebar hiển thị "Worker Online", độ trễ (lag), DLQ.

### 5.4 Alert & quy trình Triage
```
 new ──▶ acknowledged ──▶ investigating ──▶ resolved
  │            │                 └──────────▶ false_positive
  └────────────┴──────────────────────────────▶ false_positive
 (resolved / false_positive có thể mở lại → investigating)
```
- Server **chặn chuyển trạng thái sai** (ví dụ `new → resolved` trả về 409 kèm danh sách trạng thái hợp lệ).
- Lưu **lịch sử trạng thái** (ai, lúc nào), tự gán người xử lý khi acknowledge, ghi chú của analyst.
- Xem **timeline** toàn bộ sự kiện gốc khớp với alert, bấm mở từng sự kiện để xem dữ liệu chuẩn hóa.
- KPI **MTTA** (Mean Time To Acknowledge) – chỉ số SOC thực tế – hiển thị trên Overview.

### 5.5 Incident Report
Xuất Markdown/JSON gồm: tóm tắt, **IOC** (IP, user, host, domain), timeline sự kiện, lịch sử triage, ghi chú, và
**khuyến nghị xử lý theo kỹ thuật MITRE** (ví dụ T1110 → chặn IP, reset mật khẩu, bật MFA). Xem
[SAMPLE_INCIDENT_REPORT.md](../SAMPLE_INCIDENT_REPORT.md).

### 5.6 Real-time bằng SSE
`EventSource` của trình duyệt **không gửi được header Authorization**. Nếu nhét JWT vào URL thì token sẽ lộ trong
log của proxy. Giải pháp: frontend đổi JWT lấy một **ticket chỉ sống 60 giây, chỉ dùng cho stream** (`typ=stream`);
endpoint SSE từ chối access token thường. Khi mất kết nối, client lấy ticket mới và **tiếp tục từ ID cuối cùng**
(`Last-Event-ID`) → không sót alert.

### 5.7 Attack Scenario Playbooks
4 file YAML mô tả cuộc tấn công từng bước; runner phát từng sự kiện qua **đúng pipeline ingest thật**:

| Playbook | Chuỗi kỹ thuật | Rule kỳ vọng |
|---|---|---|
| SSH Brute Force → Lateral Movement | T1046 → T1110.003 → T1110.001 → T1078 → T1548.003 → T1021.004 | 6 |
| DNS Tunneling & Exfiltration | T1071.004 → T1048.003 (+ alert Suricata) | 3 |
| Phishing → Macro → C2 | T1566 → T1059.001 → T1033 → T1071.001 (+ alert Suricata) | 3 |
| Linux Privilege Escalation → Persistence | T1548.003 → T1548.001 → T1136.001 → T1053.003 | 3 |

Template hỗ trợ biến `{{attacker_ip}}`, `{{syslog_ts}}`, `{{rand:a-b}}`, `{{hex:n}}`… IP kẻ tấn công lấy ngẫu nhiên
từ dải **RFC 5737** (dải dành cho tài liệu, không phải IP thật của ai).

![Scenario đang chạy](images/09-scenario-live.png)

---

## 6. Cấu trúc mã nguồn

```
siem/
├── docker-compose.yml          5 service + profile test
├── backend/
│   ├── app/
│   │   ├── __init__.py         create_app(): nối DB, Redis, blueprint, seed
│   │   ├── config.py           cấu hình từ biến môi trường
│   │   ├── security.py         Argon2id, JWT, decorator require_auth(role)
│   │   ├── worker.py           consumer Redis Stream → engine → alert
│   │   ├── engine/             ★ lõi nghiệp vụ, không phụ thuộc Flask
│   │   │   ├── parsers.py        auth.log, eve.json, iptables
│   │   │   ├── normalizer.py     registry + NormalizedEvent + MITRE mặc định
│   │   │   ├── severity.py       chấm điểm mức độ + lý do
│   │   │   ├── correlation.py    3 loại rule, state, cooldown, dry-run
│   │   │   └── streaming.py      bọc Redis Streams (publish/group/ack/claim/tail)
│   │   ├── services/           ingestion · alerts · report · dashboard · rules · scenarios · seed
│   │   ├── controllers/        các endpoint REST + SSE
│   │   ├── models/             User, LogEvent, CorrelationRule, Alert, ScenarioRun
│   │   └── schemas/            Pydantic validate request
│   ├── scenarios/*.yml         4 playbook MITRE
│   ├── sample_logs/            auth.log + eve.json mẫu để demo import
│   └── tests/                  122 test
└── frontend/src/
    ├── api/                    client fetch + kiểu dữ liệu TypeScript
    ├── store/                  Zustand: phiên đăng nhập, luồng alert live
    ├── hooks/useAlertStream.ts kết nối SSE, tự reconnect
    ├── components/             Layout, Drawer, Badge, Timeline, Toast…
    └── pages/                  Overview, Alerts, Logs, Rules (+RuleEditor), Scenarios
```

**Gợi ý đọc code theo thứ tự:** `engine/correlation.py` → `tests/test_correlation.py` → `engine/normalizer.py` →
`services/ingestion.py` → `worker.py` → `controllers/stream.py` → `frontend/src/hooks/useAlertStream.ts`.

---

## 7. Bảo mật của chính hệ thống

Một công cụ bảo mật mà tự nó không an toàn thì mất điểm ngay. Các biện pháp đã làm:

| Biện pháp | Chi tiết |
|---|---|
| Băm mật khẩu **Argon2id** | Thuật toán thắng Password Hashing Competition, tốn bộ nhớ → khó brute force bằng GPU; tự rehash khi tham số thay đổi |
| **JWT** kiểm tra chặt | Bắt buộc `exp`, `sub`, `typ`, `iss`; phân biệt token truy cập và ticket stream |
| **RBAC** | `admin` quản lý rule; `analyst` triage, chỉ xem/dry-run rule |
| **Khóa đăng nhập** | 5 lần sai / 5 phút theo IP+email (Redis) → HTTP 429 |
| **Tự giám sát** | Đăng nhập sai vào dashboard được ghi thành log `auth` của chính SIEM |
| Chống dò user | Khi email không tồn tại vẫn chạy verify với hash giả → thời gian phản hồi tương đương |
| Validate đầu vào | Pydantic cho mọi body; regex trong rule giới hạn độ dài và compile thử; CIDR kiểm tra hợp lệ |
| Giới hạn tài nguyên | Upload ≤ 20 MB, batch ≤ 5.000, phân trang ≤ 200, stream có MAXLEN |
| Header bảo mật | CSP, X-Frame-Options DENY, nosniff, no-referrer (nginx + Flask) |
| Container | Chạy user không phải root; Compose **bắt buộc** đặt `SIEM_JWT_SECRET` |
| Frontend | Token để ở `sessionStorage` (mất khi đóng tab), tự đăng xuất khi 401 |

---

## 8. Kiểm thử & một lỗi thật đã tìm ra

**122 test tự động** (chạy không cần MongoDB/Redis thật nhờ `mongomock` + `fakeredis`):

| Nhóm | Kiểm tra gì |
|---|---|
| `test_correlation.py` | Từng toán tử; cửa sổ thời gian; cooldown; group_by ghép; sự kiện đến trễ; chuỗi sai thứ tự; cửa sổ trượt; hot reload; rule lỗi; **4 luồng đồng thời** |
| `test_normalizer.py` | Dòng `auth.log` thật (11 dạng), Suricata alert/dns, UFW, endpoint, DNS entropy, timestamp nhiều định dạng |
| `test_streaming.py` | Publish/consume/ACK, reclaim message của consumer bị crash |
| `test_api.py` | Mọi endpoint, RBAC, khóa đăng nhập, triage sai luồng, report, SSE, import file mẫu |
| `test_scenarios.py` | **Mỗi playbook phải kích hoạt đủ rule kỳ vọng** qua pipeline thật |

**Kiểm thử end-to-end trên Docker** (qua nginx): chạy cả 4 playbook → **15/15 alert kỳ vọng** đều nổ, cả 15 được
đẩy qua SSE, consumer lag = 0, DLQ trống.

### Câu chuyện debug (rất nên kể khi phỏng vấn)
Khi chụp ảnh giao diện, khung trạng thái thỉnh thoảng báo luồng cảnh báo *"Đang kết nối lại"*. Điều tra log backend thấy **240 lỗi
`TimeoutError` trong 15 phút**. Nguyên nhân: thư viện redis-py 8 có `socket_timeout` mặc định **ngắn hơn** lệnh
`XREAD BLOCK 15000ms` mà endpoint SSE dùng → Redis client tự cắt một lệnh đang chờ hợp lệ → stream đóng → trình
duyệt kết nối lại liên tục. Test cũ không bắt được vì `fakeredis` không mô phỏng socket timeout.

Cách sửa: (1) đặt `socket_timeout=30s` lớn hơn mọi lệnh block, giảm block SSE còn 10s; (2) SSE bắt lỗi Redis tạm thời
và **giữ kết nối, thử lại từ đúng vị trí**; (3) viết **test hồi quy** giả lập timeout — test này fail trên code cũ và
pass sau khi sửa. Kiểm chứng lại trên Docker: giữ kết nối 40 giây, 0 lỗi.

> Bài học: test với mock không thay được kiểm thử trên hạ tầng thật; khi sửa lỗi phải có test chứng minh lỗi.

---

## 9. Cài đặt & hướng dẫn sử dụng

### 9.1 Chạy bằng Docker (khuyên dùng)
Yêu cầu: Docker Desktop.
```powershell
cd C:\siem
copy .env.example .env        # mở .env, đặt SIEM_JWT_SECRET là chuỗi ngẫu nhiên dài
docker compose up -d --build
```
Mở **http://localhost:8080**. Giao diện hoàn toàn bằng tiếng Việt. Tài khoản dùng thử:

| Vai trò | Email | Mật khẩu |
|---|---|---|
| Analyst Tier 1 | `analyst@siem.local` | `Analyst@12345` |
| Admin SOC | `admin@siem.local` | `Admin@12345` |

Chạy test trong container: `docker compose --profile test run --rm tests` · Dừng: `docker compose down`
(thêm `-v` để xóa sạch dữ liệu).

### 9.2 Các trang
| Trang | Dùng để | Ảnh |
|---|---|---|
| **Tổng quan** | KPI, biểu đồ sự kiện theo mức độ, IP tấn công nhiều nhất, tactic MITRE, alert gần đây. Chọn khoảng 1h/6h/24h/7d | [xem](images/02-overview.png) |
| **Cảnh báo & Xử lý** | Bảng alert tự cập nhật qua SSE; lọc trạng thái/mức độ; bấm 1 dòng để mở chi tiết, chuyển trạng thái, ghi chú, xuất report | [bảng](images/03-alerts.png) · [chi tiết](images/04-alert-drawer.png) |
| **Tra cứu log** | Tìm log theo nguồn, mức độ, IP, tài khoản, máy, từ khóa, thời gian; nút **Nạp file log** | [bảng](images/05-logs.png) · [import](images/06-import.png) |
| **Luật tương quan** | Bật/tắt luật, sửa luật (giao diện trực quan hoặc JSON), **Chạy thử** để xem luật sẽ sinh bao nhiêu cảnh báo | [danh sách](images/07-rules.png) · [test](images/08-rule-editor-test.png) |
| **Mô phỏng tấn công** | Chọn kịch bản → **Chạy mô phỏng** → xem tiến trình và danh sách luật được phát hiện | [xem](images/09-scenario-live.png) |

Khung "Trạng thái hệ thống" ở góc trái dưới: **Luồng cảnh báo** (Trực tiếp / Đang kết nối lại), **Bộ tương quan**
(Hoạt động / Ngừng), số sự kiện trong hàng đợi, số **chưa xử lý** (lag) và số **lỗi** (DLQ).

### 9.3 Gửi log qua API (ví dụ)
```powershell
$tok = (Invoke-RestMethod -Method Post http://localhost:8080/api/v1/auth/login -ContentType application/json `
  -Body '{"email":"analyst@siem.local","password":"Analyst@12345"}').access_token
Invoke-RestMethod -Method Post http://localhost:8080/api/v1/logs/ingest -Headers @{Authorization="Bearer $tok"} `
  -ContentType application/json `
  -Body '{"source_type":"auth","logs":["Mar  5 10:22:09 web01 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2"]}'
```

### 9.4 Lưu ý khi demo
- Chạy lại **cùng một playbook** ngay sau đó có thể **không ra alert mới**: rule đang trong *cooldown* cho cùng
  entity (chống trùng lặp — đúng thiết kế). Muốn demo lại ngay: `docker compose restart worker` (xóa trạng thái
  trong RAM) hoặc đợi hết cooldown.
- Import `backend/sample_logs/auth.log` với **Year = 2026** để timestamp đúng.

---

## 10. Kịch bản demo 5 phút

1. Trang **Tổng quan** trống → sang **Mô phỏng tấn công**, chạy *Dò mật khẩu SSH → Di chuyển ngang trong mạng*.
2. Vừa chạy vừa nói: *"Kẻ tấn công quét cổng, thử nhiều username, brute force tài khoản deploy, đăng nhập được,
   sudo lên root rồi SSH sang máy nội bộ."* — checklist lần lượt tick ✓, toast bật lên.
3. Vào **Cảnh báo & Xử lý**, mở *Account Takeover then Privilege Escalation*: chỉ ra timeline 10 sự kiện
   (8 lần sai → đăng nhập đúng → sudo root), mã MITRE, entity `username=deploy`.
4. Bấm **Đã tiếp nhận → Đang điều tra**, ghi chú, **Đã xử lý**, bấm **Báo cáo .md** — đây là thứ Tier 1 bàn giao cho Tier 2.
5. **Tra cứu log → Nạp file log** `sample_logs/auth.log`: *"log lịch sử vẫn phát hiện được vì engine dùng event time."*
6. **Luật tương quan → SSH Brute Force → Chạy thử**: đổi ngưỡng 10 → 5 và test lại để thấy số alert thay đổi
   *trước khi* lưu — đây là cách tuning để giảm false positive.

---

## 11. Hạn chế & hướng phát triển

| Hạn chế hiện tại | Hướng cải tiến |
|---|---|
| Trạng thái correlation trong RAM của 1 worker (restart mất cửa sổ đang mở; alert đã tạo vẫn còn) | Snapshot trạng thái vào Redis; chia stream theo khóa group để scale ngang |
| Rule viết theo định dạng riêng | Import rule **Sigma** (chuẩn mở của cộng đồng) |
| Chưa làm giàu dữ liệu | GeoIP, threat intelligence (AbuseIPDB, VirusTotal) cho IOC |
| Alert đứng riêng lẻ | **Case management**: gom nhiều alert thành một incident |
| Log lưu vô thời hạn | Index TTL của MongoDB để giới hạn thời gian lưu |
| Đăng nhập nội bộ | SSO/OIDC, MFA |

---

## 12. Câu hỏi phỏng vấn thường gặp

**Q: Khác nhau giữa threshold, sequence và aggregation?**
Threshold đếm *số lần* một sự kiện xảy ra; sequence yêu cầu các sự kiện xảy ra *đúng thứ tự* trong một khoảng thời
gian; aggregation đếm *số giá trị khác nhau* của một trường. Brute force = threshold, account takeover = sequence,
port scan/password spraying = aggregation.

**Q: Brute force và password spraying khác nhau thế nào, phát hiện ra sao?**
Brute force: nhiều mật khẩu cho **một** tài khoản → đếm số lần sai (threshold). Spraying: **một** mật khẩu phổ biến
cho **nhiều** tài khoản để né cơ chế khóa tài khoản → đếm số username khác nhau từ một IP (aggregation).

**Q: Làm sao giảm false positive / alert fatigue?**
Cooldown chống trùng lặp; ngưỡng và cửa sổ tinh chỉnh được; dry-run để xem tác động trước khi bật; rule sequence
chỉ nổ khi có chuỗi hành vi (tín hiệu mạnh hơn sự kiện đơn lẻ); mức severity có giải thích lý do.

**Q: Nếu worker chết giữa chừng thì sao?**
Message chưa ACK vẫn nằm trong danh sách pending của consumer group; khi khởi động lại worker dùng XAUTOCLAIM nhận
lại và xử lý tiếp → không mất sự kiện (at-least-once). Message hỏng vào DLQ.

**Q: Vì sao dùng event time mà không dùng thời gian hệ thống?**
Log có thể đến trễ hoặc được import sau; tính theo thời điểm xảy ra mới phản ánh đúng cuộc tấn công. Kèm theo đó
engine xác định được, test được, và dry-run trên dữ liệu lịch sử.

**Q: Khi nhận một alert "Brute Force Followed by Successful Login", bạn làm gì (Tier 1)?**
Acknowledge → xem timeline: IP nguồn, tài khoản, số lần sai, thời điểm đăng nhập thành công → kiểm tra IP (nội bộ
hay ngoài, threat intel) → xem hoạt động sau đăng nhập (sudo, tạo user, kết nối sang máy khác) → nếu xác nhận:
leo thang Tier 2, khuyến nghị chặn IP, reset mật khẩu, cô lập máy → ghi chú và xuất incident report.

**Q: DNS tunneling được phát hiện thế nào?**
Dữ liệu bị mã hóa thành subdomain dài, entropy cao, thường qua bản ghi TXT, và có rất nhiều subdomain khác nhau
của cùng một domain → kết hợp đặc trưng từng truy vấn (độ dài, entropy) với rule aggregation đếm subdomain duy nhất.

**Q: Bảo mật cho chính SIEM?**
Xem phần 7: Argon2id, JWT chặt, RBAC, khóa đăng nhập, ticket SSE ngắn hạn, CSP, container non-root.

---

## 13. Bảng thuật ngữ

| Thuật ngữ | Nghĩa |
|---|---|
| **SIEM** | Hệ thống thu thập, chuẩn hóa, tương quan log và cảnh báo an ninh |
| **SOC / Tier 1 / Tier 2** | Trung tâm giám sát an ninh / analyst phân loại cảnh báo / analyst điều tra sâu |
| **Triage** | Phân loại cảnh báo: thật/giả, mức độ, cần leo thang không |
| **Normalization** | Đưa log nhiều định dạng về một lược đồ chung |
| **Correlation** | Liên kết nhiều sự kiện để phát hiện một hành vi tấn công |
| **IOC** | Indicator of Compromise – dấu hiệu xâm nhập (IP, domain, hash, user…) |
| **MITRE ATT&CK** | Khung tri thức về tactic/technique của kẻ tấn công |
| **False positive** | Cảnh báo sai (không phải tấn công thật) |
| **MTTA / MTTR** | Thời gian trung bình để tiếp nhận / xử lý xong cảnh báo |
| **Redis Streams** | Cấu trúc log append-only trong Redis, hỗ trợ consumer group như Kafka |
| **Consumer group / ACK** | Nhóm tiêu thụ chia việc; ACK = xác nhận đã xử lý xong |
| **DLQ** | Dead-letter queue – nơi chứa message không xử lý được |
| **SSE** | Server-Sent Events – server đẩy dữ liệu một chiều về trình duyệt qua HTTP |
| **Cooldown** | Khoảng thời gian không tạo alert lặp lại cho cùng rule + entity |
| **Dry-run** | Chạy thử rule trên dữ liệu cũ, không tạo alert thật |
| **Entropy Shannon** | Độ ngẫu nhiên của chuỗi ký tự |
| **Argon2id** | Thuật toán băm mật khẩu hiện đại, kháng GPU |
