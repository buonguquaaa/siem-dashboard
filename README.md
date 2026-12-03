# SIEM Dashboard — Hệ thống giám sát an ninh & phát hiện tấn công thời gian thực

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3-000000?logo=flask)
![MongoDB](https://img.shields.io/badge/MongoDB-7-47A248?logo=mongodb&logoColor=white)
![Redis](https://img.shields.io/badge/Redis_Streams-7-DC382D?logo=redis&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)
![Docker](https://img.shields.io/badge/Docker_Compose-ready-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/tests-122_passing-brightgreen)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-mapped-E4002B)

> 🇬🇧 [English version](README.en.md) · 📘 [Báo cáo chi tiết](docs/BAO_CAO_DU_AN.md) ·
> 📄 [Báo cáo sự cố mẫu](SAMPLE_INCIDENT_REPORT.md) ·
> 🔗 [Liên kết với lab phân tích CVE thật](docs/CVE_LAB_INTEGRATION.md)

![Trang tổng quan](docs/images/02-overview.png)

## Dự án này làm gì?

Hãy tưởng tượng bạn là nhân viên trực **SOC** (đội giám sát an ninh). Mỗi ngày công ty sinh ra hàng triệu dòng
log từ máy chủ, tường lửa, hệ thống phát hiện xâm nhập… Đọc tay là không thể.

**SIEM Dashboard** làm thay việc đó:

1. **Nhận log** từ nhiều nguồn, kể cả file log thật như `auth.log` của Linux hay `eve.json` của Suricata.
2. **Chuẩn hóa** mọi định dạng về một kiểu chung, tự đánh giá mức độ nguy hiểm.
3. **Tương quan sự kiện**: nối nhiều dòng log rời rạc thành một cuộc tấn công. Ví dụ:
   *đăng nhập sai 8 lần → đăng nhập được → dùng `sudo` lên root* ⇒ **tài khoản đã bị chiếm**.
4. **Bật cảnh báo ngay lập tức** lên giao diện web, gắn mã **MITRE ATT&CK** (chuẩn quốc tế về kỹ thuật tấn công).
5. Cho analyst **xử lý cảnh báo** (tiếp nhận → điều tra → đóng), ghi chú và **xuất báo cáo sự cố**.

Kèm theo **4 kịch bản tấn công mô phỏng** để bấm một nút là thấy hệ thống phát hiện ra sao.

---

## Ảnh chụp màn hình

| Danh sách cảnh báo | Chi tiết một cảnh báo |
|---|---|
| ![Cảnh báo](docs/images/03-alerts.png) | ![Chi tiết](docs/images/04-alert-drawer.png) |
| **Chạy mô phỏng tấn công — phát hiện đủ 6/6 luật** | **Sửa luật và chạy thử trước khi lưu** |
| ![Mô phỏng](docs/images/09-scenario-live.png) | ![Chạy thử luật](docs/images/08-rule-editor-test.png) |
| **Tra cứu log** | **Nạp file log thật** |
| ![Tra cứu log](docs/images/05-logs.png) | ![Nạp file](docs/images/06-import.png) |

---

## Cách hệ thống hoạt động

```
  Log (API / file / mô phỏng)
            │
            ▼
  ┌──────────────────────┐   ① Đọc & chuẩn hóa log, đánh giá mức độ
  │  Backend (Flask)     │   ② Lưu vào MongoDB
  └──────────┬───────────┘   ③ Đẩy vào hàng đợi Redis Streams
             │
             ▼
  ┌──────────────────────┐   ④ Bộ tương quan đọc hàng đợi, áp 15 luật phát hiện
  │  Worker tương quan   │   ⑤ Đủ điều kiện → tạo cảnh báo
  └──────────┬───────────┘
             │  (đẩy cảnh báo qua SSE)
             ▼
  ┌──────────────────────┐   ⑥ Cảnh báo hiện ngay trên web, không cần tải lại trang
  │  Giao diện React     │
  └──────────────────────┘
```

### 3 loại luật phát hiện

| Loại | Ý tưởng | Ví dụ |
|---|---|---|
| **Ngưỡng** (threshold) | Đếm **số lần** một sự kiện xảy ra | 1 IP đăng nhập sai ≥ 10 lần trong 2 phút → dò mật khẩu |
| **Chuỗi** (sequence) | Các sự kiện xảy ra **đúng thứ tự** | sai nhiều lần → đăng nhập được → lên root → chiếm tài khoản |
| **Tổng hợp** (aggregation) | Đếm số **giá trị khác nhau** | 1 IP chạm ≥ 15 cổng khác nhau trong 60 giây → quét cổng |

### 4 kịch bản tấn công có sẵn

| Kịch bản | Diễn biến | Số luật phải phát hiện |
|---|---|---|
| Dò mật khẩu SSH → Di chuyển ngang | quét cổng → thử nhiều username → dò mật khẩu → đăng nhập → sudo root → SSH sang máy khác | 6 |
| DNS Tunneling & đánh cắp dữ liệu | dữ liệu bị mã hóa, giấu trong truy vấn DNS gửi ra ngoài | 3 |
| Phishing → Macro → C2 | bấm link lừa đảo → mở file Word có macro → PowerShell → mã độc gọi về máy chủ điều khiển | 3 |
| Nâng quyền Linux → Duy trì truy cập | đoán mật khẩu sudo → lợi dụng SUID → tạo tài khoản backdoor → cài cron | 3 |

---

## Chạy thử trên máy của bạn

Cần cài **Docker Desktop**. Mở PowerShell:

```powershell
git clone https://github.com/buonguquaaa/siem-dashboard.git
cd siem-dashboard
copy .env.example .env
```

Mở file `.env`, sửa dòng `SIEM_JWT_SECRET=` thành một chuỗi ngẫu nhiên dài bất kỳ, rồi chạy:

```powershell
docker compose up -d --build
```

Đợi khoảng 1–2 phút rồi mở **http://localhost:8080**. Đăng nhập bằng tài khoản dùng thử:

| Vai trò | Email | Mật khẩu |
|---|---|---|
| Analyst (xử lý cảnh báo) | `analyst@siem.local` | `Analyst@12345` |
| Quản trị viên (sửa luật) | `admin@siem.local` | `Admin@12345` |

Tắt hệ thống: `docker compose down` · Xóa sạch dữ liệu: `docker compose down -v`

### Dùng thử trong 5 phút
1. Vào **Mô phỏng tấn công** → bấm **Chạy mô phỏng** ở kịch bản *Dò mật khẩu SSH*. Xem danh sách luật được tick ✓ lần lượt.
2. Vào **Cảnh báo & Xử lý** → bấm cảnh báo *Account Takeover then Privilege Escalation* → xem dòng thời gian 10 sự kiện.
3. Bấm **Đã tiếp nhận** → **Đang điều tra** → viết ghi chú → **Đã xử lý** → bấm **Báo cáo .md** để tải báo cáo.
4. Vào **Tra cứu log** → **Nạp file log** → chọn `backend/sample_logs/auth.log` (năm 2026) → hệ thống vẫn phát hiện tấn công trong log cũ.
5. Vào **Luật tương quan** → mở *SSH Brute Force* → đổi ngưỡng từ 10 xuống 5 → **Chạy thử** để xem số cảnh báo thay đổi trước khi lưu.

> 💡 Chạy lại cùng một kịch bản ngay lập tức sẽ **không ra cảnh báo mới**: luật đang trong thời gian *chống lặp*
> để tránh spam. Muốn demo lại ngay thì chạy `docker compose restart worker`.

---

## Công nghệ sử dụng

| Phần | Công nghệ | Dùng để |
|---|---|---|
| Backend | Python 3.12, Flask, Pydantic | API, chuẩn hóa log, kiểm tra dữ liệu đầu vào |
| Cơ sở dữ liệu | MongoDB | Lưu log (mỗi nguồn một cấu trúc khác nhau), cảnh báo, luật |
| Hàng đợi | Redis Streams | Chuyển sự kiện từ API sang bộ tương quan, không mất dữ liệu khi lỗi |
| Thời gian thực | Server-Sent Events (SSE) | Đẩy cảnh báo về trình duyệt ngay lập tức |
| Giao diện | React 19, TypeScript, Recharts | Trang web và biểu đồ |
| Triển khai | Docker Compose, nginx | Chạy 5 thành phần bằng một lệnh |
| Kiểm thử | pytest (122 test) | Kiểm tra từng luật và cả 4 kịch bản tấn công |

## Bảo mật cho chính hệ thống
- Mật khẩu băm bằng **Argon2id**; đăng nhập bằng **JWT**; phân quyền admin / analyst.
- Sai mật khẩu 5 lần → khóa 5 phút; các lần đăng nhập sai được **ghi lại thành log trong chính SIEM**.
- Kết nối cảnh báo thời gian thực dùng "vé" chỉ sống 60 giây, không để lộ token trên URL.
- Kiểm tra mọi dữ liệu gửi lên, giới hạn dung lượng file, header bảo mật (CSP), container không chạy bằng root.

## Kiểm thử
- **122 test tự động**, trong đó mỗi kịch bản tấn công đều phải bị phát hiện đủ.
- Đã chạy thật trên Docker: 4 kịch bản → **15/15 cảnh báo** đúng như mong đợi, không mất sự kiện nào.
- Một lỗi thật tìm ra khi chạy trên hạ tầng thật (kết nối cảnh báo bị ngắt liên tục do cấu hình timeout của Redis)
  đã được sửa và có test chứng minh — xem mục 8 trong [báo cáo chi tiết](docs/BAO_CAO_DU_AN.md).

## Cấu trúc thư mục

```
backend/
  app/engine/        lõi: đọc log, chuẩn hóa, đánh giá mức độ, bộ tương quan
  app/services/      nạp log, cảnh báo, báo cáo, tổng quan, kịch bản, dữ liệu mặc định
  app/controllers/   các API
  app/worker.py      tiến trình tương quan chạy nền
  scenarios/         4 kịch bản tấn công (YAML)
  sample_logs/       file log mẫu để thử chức năng nạp file
  tests/             122 test
frontend/src/        giao diện React (pages = các trang, components = thành phần dùng chung)
docs/                báo cáo dự án, nội dung CV, ảnh chụp màn hình
```

## Hướng phát triển
- Lưu trạng thái tương quan vào Redis để chạy nhiều worker song song.
- Nhập luật theo chuẩn **Sigma**; làm giàu IOC bằng GeoIP / threat intelligence.
- Gom nhiều cảnh báo thành một vụ việc (case management); đăng nhập SSO + MFA.
