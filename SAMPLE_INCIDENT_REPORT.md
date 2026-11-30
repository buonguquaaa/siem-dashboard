# Báo cáo sự cố — Account Takeover then Privilege Escalation

> Tạo lúc 2026-11-30T17:13:06.483340+00:00 bởi SIEM Dashboard · Mã cảnh báo `6b0dae9c775b9942b3b87a8a`

## 1. Tóm tắt

| Mục | Giá trị |
|---|---|
| Mức độ | **NGHIÊM TRỌNG** |
| Trạng thái | Đã xử lý |
| Rule phát hiện | Account Takeover then Privilege Escalation (loại chuỗi) |
| Gom theo | `username` = `deploy` |
| Số sự kiện khớp | 10 |
| Sự kiện đầu / cuối | 2026-11-30T17:13:00+00:00 → 2026-11-30T17:13:00+00:00 |
| Người xử lý | tier1_analyst |
| MITRE tactic | Credential Access, Privilege Escalation |
| MITRE technique | T1110, T1078, T1548.003 |

**Logic phát hiện:** Hoàn tất chuỗi hành vi cho username=deploy: failed_logins(8) -> successful_login(1) -> privilege_escalation(1) trong 0 giây

**Mô tả rule:** Cùng một tài khoản: sai từ 3 lần -> đăng nhập được -> lên root bằng sudo/su, trong 15 phút.

## 2. Dấu hiệu xâm nhập (IOC)

- **IP nguồn:** `203.0.113.234`
- **Tài khoản:** `deploy`
- **Máy (host):** `web01`

## 3. Dòng thời gian sự kiện

| # | Thời gian (UTC) | Nguồn | Sự kiện | Mức độ | IP nguồn | Tài khoản | Máy | Nội dung |
|---|---|---|---|---|---|---|---|---|
| 1 | 2026-11-30T17:13:00+00:00 | auth | login_failure | low | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[5110]: Failed password for deploy from 203.0.113.234 port 55386 ssh2 |
| 2 | 2026-11-30T17:13:00+00:00 | auth | login_failure | low | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[2867]: Failed password for deploy from 203.0.113.234 port 33564 ssh2 |
| 3 | 2026-11-30T17:13:00+00:00 | auth | login_failure | low | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[8042]: Failed password for deploy from 203.0.113.234 port 54378 ssh2 |
| 4 | 2026-11-30T17:13:00+00:00 | auth | login_failure | low | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[4116]: Failed password for deploy from 203.0.113.234 port 52138 ssh2 |
| 5 | 2026-11-30T17:13:00+00:00 | auth | login_failure | low | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[5311]: Failed password for deploy from 203.0.113.234 port 35237 ssh2 |
| 6 | 2026-11-30T17:13:00+00:00 | auth | login_failure | low | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[5882]: Failed password for deploy from 203.0.113.234 port 56298 ssh2 |
| 7 | 2026-11-30T17:13:00+00:00 | auth | login_failure | low | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[3880]: Failed password for deploy from 203.0.113.234 port 41891 ssh2 |
| 8 | 2026-11-30T17:13:00+00:00 | auth | login_failure | low | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[7056]: Failed password for deploy from 203.0.113.234 port 37882 ssh2 |
| 9 | 2026-11-30T17:13:00+00:00 | auth | login_success | info | 203.0.113.234 | deploy | web01 | Nov 30 17:13:00 web01 sshd[4024]: Accepted password for deploy from 203.0.113.234 port 42391 ssh2 |
| 10 | 2026-11-30T17:13:00+00:00 | auth | privilege_escalation | high | - | deploy | web01 | Nov 30 17:13:00 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash |

## 4. Lịch sử xử lý

- 2026-11-30T17:13:00.591000+00:00 — **∅ → Mới** bởi correlation-engine
- 2026-11-30T17:13:06.431000+00:00 — **Mới → Đã tiếp nhận** bởi tier1_analyst
- 2026-11-30T17:13:06.443000+00:00 — **Đã tiếp nhận → Đang điều tra** bởi tier1_analyst
- 2026-11-30T17:13:06.471000+00:00 — **Đang điều tra → Đã xử lý** bởi tier1_analyst

## 5. Ghi chú của analyst

- **tier1_analyst** (2026-11-30T17:13:06.462000+00:00): Xác nhận: mật khẩu tài khoản deploy bị đoán ra từ IP 203.0.113.x, kẻ tấn công đã có shell root. Đã chuyển Tier 2 và cô lập máy web01.
- **tier1_analyst** (2026-11-30T17:13:06.471000+00:00): Đã đổi mật khẩu, chặn IP tấn công trên firewall, rà soát lại file sudoers.

## 6. Khuyến nghị xử lý

1. Chặn (các) IP tấn công trên firewall biên / fail2ban.
2. Buộc đổi mật khẩu các tài khoản bị nhắm tới và kiểm tra đã bật MFA.
3. Tắt đăng nhập SSH bằng mật khẩu nếu có thể (chỉ dùng key + MFA).
4. Coi tài khoản đã bị chiếm: thu hồi phiên đăng nhập, đổi mật khẩu và API key.
5. Rà soát toàn bộ hoạt động của tài khoản kể từ lần đăng nhập thành công đầu tiên.
6. Rà soát `/etc/sudoers` và log sudo; gỡ các file SUID bất thường (`find / -perm -4000`).

---
_Phân loại: TLP:AMBER — chỉ dùng nội bộ đội SOC._
