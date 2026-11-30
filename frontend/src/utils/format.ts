import type { AlertStatus, RuleType, Severity } from "@/api/types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const STATUSES: AlertStatus[] = ["new", "acknowledged", "investigating", "resolved", "false_positive"];
export const SOURCE_TYPES = ["firewall", "ids", "auth", "endpoint", "dns", "proxy", "generic"] as const;

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Nghiêm trọng",
  high: "Cao",
  medium: "Trung bình",
  low: "Thấp",
  info: "Thông tin",
};

export const STATUS_LABEL: Record<AlertStatus, string> = {
  new: "Mới",
  acknowledged: "Đã tiếp nhận",
  investigating: "Đang điều tra",
  resolved: "Đã xử lý",
  false_positive: "Cảnh báo sai",
};

export const RULE_TYPE_LABEL: Record<RuleType, string> = {
  threshold: "Ngưỡng",
  sequence: "Chuỗi",
  aggregation: "Tổng hợp",
};

export const SOURCE_LABEL: Record<string, string> = {
  firewall: "Tường lửa",
  ids: "IDS (Suricata)",
  auth: "Xác thực (auth.log)",
  endpoint: "Máy trạm",
  dns: "DNS",
  proxy: "Proxy web",
  generic: "Khác",
};

export const RUN_STATUS_LABEL: Record<string, string> = {
  pending: "Đang chờ",
  running: "Đang chạy",
  completed: "Hoàn tất",
  failed: "Lỗi",
  cancelled: "Đã dừng",
};

/** MITRE ATT&CK tactic names in Vietnamese (official English name kept in tooltips). */
export const TACTIC_LABEL: Record<string, string> = {
  "Reconnaissance": "Trinh sát",
  "Initial Access": "Xâm nhập ban đầu",
  "Execution": "Thực thi",
  "Persistence": "Duy trì truy cập",
  "Privilege Escalation": "Nâng quyền",
  "Defense Evasion": "Né tránh phòng thủ",
  "Credential Access": "Đánh cắp thông tin đăng nhập",
  "Discovery": "Khám phá hệ thống",
  "Lateral Movement": "Di chuyển ngang",
  "Collection": "Thu thập dữ liệu",
  "Command and Control": "Điều khiển từ xa (C2)",
  "Command And Control": "Điều khiển từ xa (C2)",
  "Exfiltration": "Đánh cắp dữ liệu ra ngoài",
  "Impact": "Phá hoại",
};
export const tacticLabel = (t: string) => TACTIC_LABEL[t] ?? t;

const dtf = new Intl.DateTimeFormat("vi-VN", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : dtf.format(d);
}

export function timeAgo(iso: string | null | undefined): string {
  if (!iso) return "—";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 5) return "vừa xong";
  if (s < 60) return `${s} giây trước`;
  if (s < 3600) return `${Math.floor(s / 60)} phút trước`;
  if (s < 86400) return `${Math.floor(s / 3600)} giờ trước`;
  return `${Math.floor(s / 86400)} ngày trước`;
}

export function fmtNumber(n: number | null | undefined): string {
  return n === null || n === undefined ? "—" : new Intl.NumberFormat("vi-VN").format(n);
}

export function fmtDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 60) return `${Math.round(seconds)} giây`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} phút`;
  return `${(seconds / 3600).toFixed(1)} giờ`;
}

export function fmtWindow(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600} giờ`;
  if (seconds >= 60 && seconds % 60 === 0) return `${seconds / 60} phút`;
  return `${seconds} giây`;
}

export function mitreUrl(technique: string): string {
  const [base, sub] = technique.split(".");
  return `https://attack.mitre.org/techniques/${base}/${sub ? `${sub}/` : ""}`;
}
