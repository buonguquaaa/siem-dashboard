import type { AlertStatus, Severity } from "@/api/types";
import { SEVERITY_COLOR, STATUS_LABEL, mitreUrl } from "@/utils/format";

export function SeverityBadge({ severity }: { severity: Severity }) {
  const c = SEVERITY_COLOR[severity];
  return (
    <span
      className="badge"
      style={{ color: c, background: `color-mix(in srgb, ${c} 14%, transparent)`, borderColor: `color-mix(in srgb, ${c} 35%, transparent)` }}
    >
      <span style={{ width: 6, height: 6, borderRadius: 9, background: c }} />
      {severity}
    </span>
  );
}

const STATUS_COLOR: Record<AlertStatus, string> = {
  new: "#38bdf8",
  acknowledged: "#a78bfa",
  investigating: "#fbbf24",
  resolved: "#34d399",
  false_positive: "#94a3b8",
};

export function StatusBadge({ status }: { status: AlertStatus }) {
  const c = STATUS_COLOR[status];
  return (
    <span className="badge" style={{ color: c, background: `color-mix(in srgb, ${c} 12%, transparent)`, textTransform: "none" }}>
      {STATUS_LABEL[status]}
    </span>
  );
}

export function MitreChip({ technique }: { technique: string }) {
  return (
    <a className="chip" href={mitreUrl(technique)} target="_blank" rel="noreferrer noopener" title="Open in MITRE ATT&CK">
      {technique}
    </a>
  );
}

export function SeverityDot({ severity }: { severity: Severity }) {
  return <span style={{ display: "inline-block", width: 8, height: 8, borderRadius: 9, background: SEVERITY_COLOR[severity] }} />;
}
