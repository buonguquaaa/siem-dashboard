# Nội dung đưa vào CV

> Chọn **một** phiên bản phù hợp độ dài CV. Thay `<link>` bằng link repo GitHub sau khi push
> (gợi ý: `https://github.com/buonguquaaa/siem-dashboard`).

---

## A. Bản tiếng Anh (khuyên dùng — CV IT thường viết tiếng Anh)

### Phiên bản đầy đủ (mục Projects)

**SIEM Dashboard — Real-time Threat Detection & SOC Triage Platform** · *Personal project* · `<link>`
*Python, Flask, MongoDB, Redis Streams, React 19, TypeScript, Docker, MITRE ATT&CK*

- Built a containerized SIEM (5 services) that ingests **real log formats** — Linux `auth.log`, Suricata `eve.json`,
  iptables/UFW — normalizes 7 source types into a common schema and assigns explainable severity.
- Designed an **event-time correlation engine** with **threshold, sequence and aggregation** rules (17 operators,
  sliding windows, per-entity cooldown, thread-safe state) and shipped **15 detections** mapped to **MITRE ATT&CK**
  (brute force, password spraying, port scan, account takeover, lateral movement, DNS tunneling, C2 beaconing…).
- Implemented an **at-least-once pipeline** on Redis Streams consumer groups (ACK after processing, XAUTOCLAIM
  recovery, dead-letter queue, hot-reload of rules) and **real-time alert streaming over SSE**.
- Delivered the SOC Tier-1 workflow: alert triage lifecycle with audit trail, analyst notes, event timeline,
  **Markdown/JSON incident reports** with IOCs and MITRE-based response actions, MTTA metric, rule **dry-run** for tuning.
- Wrote **4 YAML attack playbooks** (phishing → C2, DNS exfiltration, privilege escalation, SSH lateral movement)
  replayed through the live pipeline; **122 pytest tests** assert every playbook triggers its expected detections.
- Hardened the platform: Argon2id, JWT + RBAC, login lockout with self-monitoring, short-lived SSE tickets, CSP,
  non-root containers; found and fixed a production-only Redis socket-timeout bug with a regression test.

### Phiên bản ngắn (3 dòng)

**SIEM Dashboard** — Python · Redis Streams · MongoDB · React · Docker · `<link>`
- Real-time SIEM: parses auth.log / Suricata eve.json, correlates events with threshold, sequence and aggregation
  rules (15 MITRE ATT&CK detections), streams alerts to a React dashboard over SSE.
- SOC triage workflow with incident report export; 4 attack-simulation playbooks; 122 automated tests.

### Một dòng (khi CV đã chật)
Built a real-time SIEM (Python, Redis Streams, React) with MITRE-mapped correlation rules, SOC triage and incident
reporting — `<link>`

---

## B. Bản tiếng Việt

**SIEM Dashboard — Hệ thống phát hiện mối đe dọa thời gian thực & xử lý sự cố SOC** · *Dự án cá nhân* · `<link>`
*Python, Flask, MongoDB, Redis Streams, React 19, TypeScript, Docker, MITRE ATT&CK*

- Xây dựng SIEM chạy trên Docker (5 service), nạp log **định dạng thật** (Linux `auth.log`, Suricata `eve.json`,
  iptables/UFW), chuẩn hóa 7 loại nguồn về một lược đồ chung và tự đánh giá mức độ nghiêm trọng có giải thích.
- Thiết kế **correlation engine** theo thời gian sự kiện với 3 loại rule **threshold / sequence / aggregation**;
  15 rule phát hiện gắn **MITRE ATT&CK** (brute force, password spraying, quét cổng, chiếm tài khoản, lateral
  movement, DNS tunneling, C2 beaconing…).
- Pipeline **Redis Streams** đảm bảo không mất sự kiện (consumer group, ACK, XAUTOCLAIM, DLQ, hot-reload rule);
  đẩy cảnh báo **real-time qua SSE**.
- Hoàn thiện quy trình **SOC Tier 1**: vòng đời triage, ghi chú, timeline sự kiện, **xuất Incident Report** (IOC,
  khuyến nghị xử lý theo MITRE), chỉ số MTTA, chạy thử rule (dry-run) để tinh chỉnh.
- Viết **4 kịch bản tấn công YAML** chạy qua pipeline thật; **122 test tự động** kiểm chứng mọi kịch bản đều bị phát hiện.

---

## C. Mục Skills (gợi ý thêm vào CV)

- **Security Operations:** SIEM, log analysis, detection engineering, alert triage, incident reporting,
  MITRE ATT&CK, IOC extraction, Suricata, Linux auth logs
- **Programming:** Python (Flask, Pydantic, pytest), TypeScript/React
- **Data & Infra:** MongoDB, Redis Streams, Docker Compose, nginx, REST API, Server-Sent Events
- **Security engineering:** Argon2, JWT, RBAC, input validation, secure headers (CSP)

---

## D. Thông tin repo GitHub

- **Tên repo:** `siem-dashboard`
- **Description:** `Real-time SIEM: log normalization (auth.log, Suricata eve.json), Redis Streams pipeline, threshold/sequence/aggregation correlation, MITRE ATT&CK playbooks, SOC triage dashboard (React).`
- **Topics:** `siem` `soc` `cybersecurity` `blue-team` `detection-engineering` `mitre-attack` `threat-detection`
  `suricata` `log-analysis` `redis-streams` `flask` `react` `typescript` `docker`
- **Ảnh đại diện repo (Social preview):** dùng `docs/images/02-overview.png`
  (Settings → General → Social preview).
- **Pin** repo này lên trang profile GitHub.

---

## E. Câu giới thiệu dự án khi phỏng vấn (khoảng 30 giây)

> "Em xây một SIEM thu nhỏ để hiểu cách SOC phát hiện tấn công từ đầu đến cuối. Hệ thống nhận log thật như
> auth.log của Linux và eve.json của Suricata, chuẩn hóa về một định dạng chung, rồi đưa qua Redis Streams cho một
> correlation engine. Engine có 3 kiểu rule: đếm số lần như brute force, chuỗi theo thứ tự như đăng nhập sai nhiều
> lần rồi đăng nhập được rồi sudo lên root, và đếm giá trị khác nhau như quét cổng hay password spraying. Cảnh báo
> gắn mã MITRE ATT&CK, đẩy real-time lên dashboard; analyst có thể triage, ghi chú và xuất incident report. Em viết
> 4 kịch bản tấn công để kiểm chứng, và có 122 test tự động đảm bảo mỗi kịch bản đều bị phát hiện."
