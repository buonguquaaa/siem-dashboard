# Liên kết với bài lab phân tích CVE thật (soc-home-lab)

Repo đồng hành: **[github.com/buonguquaaa/soc-home-lab](https://github.com/buonguquaaa/soc-home-lab)
— lab-04-cve-nday**. Ở đó, 3 CVE thật (CVE-2021-44228 Log4Shell, CVE-2021-41773, CVE-2021-42013)
được khai thác thật trong Docker (RCE thật: `id`, `uname -a`, đọc `/etc/passwd`), bắt PCAP thật,
viết luật Suricata tự tay và kiểm chứng ngược trên chính PCAP vừa bắt.

## Vì sao hệ thống này đã sẵn sàng phát hiện các CVE đó

Pipeline của dự án này (`backend/app/engine/parsers.py`) **đã hỗ trợ sẵn** việc đọc `event_type:
"alert"` từ Suricata eve.json, chuẩn hoá thành `event_type: ids_alert` với các trường
`signature`, `signature_id`, `ids_severity`, ánh xạ MITRE. Luật tương quan có sẵn
**"High Severity IDS Alert"** (`backend/app/services/seed.py`) được viết tổng quát — khớp mọi
cảnh báo IDS mức `high`/`critical`, gộp theo (IP nguồn + signature_id) — nghĩa là nó **đã** bắt
được bất kỳ luật Suricata nào mức ưu tiên cao, bao gồm 3 luật tự viết cho CVE-2021-44228 /
CVE-2021-41773 / CVE-2021-42013 trong lab trên, **mà không cần sửa code**.

Đã kiểm chứng thủ công: 2 file `eve.json` thật từ lab CVE (bắt khi khai thác Log4Shell và
Apache RCE) đều có `"severity":1` (ưu tiên cao nhất của Suricata) → qua công thức tính độ
nghiêm trọng của dự án này (`backend/app/engine/severity.py`, `ids_score = {1: 3, 2: 2, 3: 1}`)
→ mức `high`, đúng ngưỡng mà rule "High Severity IDS Alert" yêu cầu.

## Ghi chú trung thực

Việc này được kiểm chứng **bằng đọc code và tính tay theo đúng công thức trong
`severity.py`/`correlation.py`**, chưa chạy thật qua toàn bộ pipeline ingest→MongoDB→Redis
Streams→tương quan của dự án (cần dựng cả stack để test). Muốn tự kiểm chứng: nạp 2 file
`eve.json` từ `lab-04-cve-nday/results/{log4shell,apache-traversal}/eve.json` của repo
`soc-home-lab` qua endpoint ingest Suricata của dự án này, rồi xem cảnh báo "High Severity IDS
Alert" có xuất hiện trên dashboard không: `POST /api/logs/ingest` với `source_type: "eve_json"`
(xem `backend/app/controllers/logs.py`), nạp thẳng nội dung file `eve.json`.
