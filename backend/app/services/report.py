"""Incident Report generation (Markdown / JSON) for a single alert — Vietnamese output."""
from __future__ import annotations

from collections import Counter
from typing import Any

from app.engine.timeutil import utcnow
from app.models import Alert, CorrelationRule

from .alerts import matched_events

STATUS_VI = {
    "new": "Mới",
    "acknowledged": "Đã tiếp nhận",
    "investigating": "Đang điều tra",
    "resolved": "Đã xử lý",
    "false_positive": "Cảnh báo sai",
}
SEVERITY_VI = {"critical": "NGHIÊM TRỌNG", "high": "CAO", "medium": "TRUNG BÌNH", "low": "THẤP", "info": "THÔNG TIN"}
RULE_TYPE_VI = {"threshold": "ngưỡng", "sequence": "chuỗi", "aggregation": "tổng hợp"}

# Hành động ngăn chặn / khắc phục khuyến nghị theo kỹ thuật MITRE (khớp theo tiền tố).
RESPONSE_PLAYBOOK: dict[str, list[str]] = {
    "T1110": ["Chặn (các) IP tấn công trên firewall biên / fail2ban.",
              "Buộc đổi mật khẩu các tài khoản bị nhắm tới và kiểm tra đã bật MFA.",
              "Tắt đăng nhập SSH bằng mật khẩu nếu có thể (chỉ dùng key + MFA)."],
    "T1078": ["Coi tài khoản đã bị chiếm: thu hồi phiên đăng nhập, đổi mật khẩu và API key.",
              "Rà soát toàn bộ hoạt động của tài khoản kể từ lần đăng nhập thành công đầu tiên."],
    "T1021": ["Kiểm tra `~/.ssh/authorized_keys` và known_hosts trên mọi máy mà tài khoản đã truy cập.",
              "Cô lập các máy bị truy cập qua lateral movement cho đến khi điều tra xong."],
    "T1071.004": ["Chặn / sinkhole domain tunneling trên DNS resolver nội bộ.",
                  "Cô lập máy nguồn và thu thập bộ nhớ (memory) để phân tích công cụ tunneling."],
    "T1071": ["Chặn domain/IP C2 trên proxy và firewall.",
              "Cô lập máy đang beacon (network containment bằng EDR)."],
    "T1048": ["Ước tính lượng dữ liệu bị đưa ra ngoài từ log DNS/proxy.",
              "Báo bộ phận bảo vệ dữ liệu / pháp chế để đánh giá nghĩa vụ thông báo rò rỉ."],
    "T1566": ["Xóa email phishing khỏi mọi hộp thư, chặn người gửi / URL.",
              "Đổi mật khẩu người dùng đã bấm link; nhắc nhở nâng cao nhận thức bảo mật."],
    "T1059": ["Thu thập cây tiến trình và dòng lệnh; truy tìm cùng hash/lệnh trên các máy khác.",
              "Bật PowerShell ScriptBlock logging nếu chưa bật."],
    "T1548": ["Rà soát `/etc/sudoers` và log sudo; gỡ các file SUID bất thường (`find / -perm -4000`)."],
    "T1053": ["Xóa scheduled task / cron độc hại và tìm payload mà chúng chạy."],
    "T1136": ["Vô hiệu hóa và điều tra tài khoản mới được tạo; xác định ai đã tạo."],
    "T1046": ["Kiểm tra dịch vụ nào bị quét đang mở ra ngoài; chặn IP quét và theo dõi hoạt động tiếp theo."],
    "T1003": ["Coi mọi thông tin đăng nhập trên máy đã bị lộ: đổi toàn bộ; cô lập máy."],
}


def _recommendations(techniques: list[str]) -> list[str]:
    recs: list[str] = []
    for tech in techniques:
        for prefix in sorted(RESPONSE_PLAYBOOK, key=len, reverse=True):
            if tech.startswith(prefix):
                recs.extend(r for r in RESPONSE_PLAYBOOK[prefix] if r not in recs)
                break
    if not recs:
        recs.append("Đối chiếu cảnh báo với log gốc và chuyển lên Tier 2 nếu xác nhận là tấn công thật.")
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
    rule_type = RULE_TYPE_VI.get(a.get("rule_type") or "", a.get("rule_type") or "-")
    lines = [
        f"# Báo cáo sự cố — {a['rule_name']}",
        "",
        f"> Tạo lúc {report['report_generated_at']} bởi SIEM Dashboard · Mã cảnh báo `{a['id']}`",
        "",
        "## 1. Tóm tắt",
        "",
        "| Mục | Giá trị |",
        "|---|---|",
        f"| Mức độ | **{SEVERITY_VI.get(a['severity'], a['severity'].upper())}** |",
        f"| Trạng thái | {STATUS_VI.get(a['status'], a['status'])} |",
        f"| Rule phát hiện | {_md_escape(a['rule_name'])} (loại {rule_type}) |",
        f"| Gom theo | `{'+'.join(a.get('group_by') or [])}` = `{_md_escape(a.get('group_value'))}` |",
        f"| Số sự kiện khớp | {a['event_count']} |",
        f"| Sự kiện đầu / cuối | {a.get('first_event_at')} → {a.get('last_event_at')} |",
        f"| Người xử lý | {a.get('assignee') or 'chưa phân công'} |",
        f"| MITRE tactic | {', '.join(a['mitre_tactics']) or '-'} |",
        f"| MITRE technique | {', '.join(a['mitre_techniques']) or '-'} |",
        "",
        f"**Logic phát hiện:** {_md_escape(a.get('summary'))}",
        "",
    ]
    if rule.get("description"):
        lines += [f"**Mô tả rule:** {rule['description']}", ""]
    lines += ["## 2. Dấu hiệu xâm nhập (IOC)", ""]
    for label, key in (("IP nguồn", "source_ips"), ("IP đích", "dest_ips"), ("Tài khoản", "usernames"),
                       ("Máy (host)", "hostnames"), ("Domain", "domains")):
        if iocs.get(key):
            lines.append(f"- **{label}:** " + ", ".join(f"`{v}`" for v in iocs[key]))
    lines += ["", "## 3. Dòng thời gian sự kiện", "",
              "| # | Thời gian (UTC) | Nguồn | Sự kiện | Mức độ | IP nguồn | Tài khoản | Máy | Nội dung |",
              "|---|---|---|---|---|---|---|---|---|"]
    for i, e in enumerate(report["timeline"][:200], 1):
        msg = (e.get("raw_message") or "")[:140]
        lines.append(
            f"| {i} | {e['timestamp']} | {e['source_type']} | {e['event_type']} | {e['severity']} | "
            f"{_md_escape(e.get('source_ip'))} | {_md_escape(e.get('username'))} | {_md_escape(e.get('hostname'))} | "
            f"{_md_escape(msg)} |"
        )
    if len(report["timeline"]) > 200:
        lines.append(f"\n_… còn {len(report['timeline']) - 200} sự kiện nữa trong bản xuất JSON._")
    lines += ["", "## 4. Lịch sử xử lý", ""]
    for h in a.get("status_history", []):
        frm = STATUS_VI.get(h["from"], "∅") if h["from"] else "∅"
        lines.append(f"- {h['at']} — **{frm} → {STATUS_VI.get(h['to'], h['to'])}** bởi {h['actor']}")
    lines += ["", "## 5. Ghi chú của analyst", ""]
    notes = a.get("analyst_notes") or []
    lines += [f"- **{n['author']}** ({n['created_at']}): {n['text']}" for n in notes] or ["_Chưa có ghi chú._"]
    lines += ["", "## 6. Khuyến nghị xử lý", ""]
    lines += [f"{i}. {r}" for i, r in enumerate(report["recommendations"], 1)]
    lines += ["", "---", "_Phân loại: TLP:AMBER — chỉ dùng nội bộ đội SOC._", ""]
    return "\n".join(lines)
