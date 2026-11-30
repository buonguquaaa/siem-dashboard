import { useState } from "react";
import type { LogEvent } from "@/api/types";
import { fmtTime } from "@/utils/format";
import { MitreChip, SeverityBadge } from "./Badges";
import styles from "./EventTimeline.module.css";

export function EventDetails({ ev }: { ev: LogEvent }) {
  const fields: [string, unknown][] = [
    ["nguồn", ev.source_type],
    ["loại sự kiện", ev.event_type],
    ["hành động", ev.action],
    ["nguồn (IP:cổng)", ev.source_ip ? `${ev.source_ip}${ev.source_port ? `:${ev.source_port}` : ""}` : null],
    ["đích (IP:cổng)", ev.dest_ip || ev.dest_port ? `${ev.dest_ip ?? "?"}${ev.dest_port ? `:${ev.dest_port}` : ""}` : null],
    ["giao thức", ev.protocol],
    ["máy (host)", ev.hostname],
    ["tài khoản", ev.username],
    ["mitre", ev.mitre_technique ? `${ev.mitre_tactic ?? ""} · ${ev.mitre_technique}` : null],
    ["nạp từ", ev.ingest_source],
  ];
  return (
    <div className={styles.details}>
      <dl>
        {fields
          .filter(([, v]) => v !== null && v !== undefined && v !== "")
          .map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd className="mono">{String(v)}</dd>
            </div>
          ))}
      </dl>
      {ev.tags.length > 0 && (
        <div className="row" style={{ marginBottom: 8 }}>
          {ev.tags.map((t) => (
            <span key={t} className="chip">#{t}</span>
          ))}
        </div>
      )}
      <div className="faint" style={{ fontSize: 11, margin: "6px 0 4px" }}>dữ liệu đã chuẩn hóa (normalized)</div>
      <pre>{JSON.stringify(ev.normalized, null, 2)}</pre>
    </div>
  );
}

export function EventTimeline({ events }: { events: LogEvent[] }) {
  const [open, setOpen] = useState<string | null>(null);
  if (!events.length) return <div className="empty">Không có sự kiện</div>;
  const t0 = new Date(events[0].timestamp).getTime();
  return (
    <ol className={styles.timeline}>
      {events.map((ev, i) => {
        const delta = Math.round((new Date(ev.timestamp).getTime() - t0) / 1000);
        return (
          <li key={ev.id} className={styles.item}>
            <span className={styles.marker} data-sev={ev.severity} />
            <button className={styles.head} onClick={() => setOpen(open === ev.id ? null : ev.id)} aria-expanded={open === ev.id}>
              <span className="faint mono" style={{ width: 28 }}>#{i + 1}</span>
              <span className="mono" style={{ fontSize: 12 }}>{fmtTime(ev.timestamp)}</span>
              <span className="faint mono" style={{ fontSize: 11 }}>+{delta}s</span>
              <SeverityBadge severity={ev.severity} />
              <span className="chip">{ev.event_type}</span>
              {ev.mitre_technique && <MitreChip technique={ev.mitre_technique} />}
              <span className={`truncate ${styles.msg}`}>{ev.raw_message}</span>
            </button>
            {open === ev.id && <EventDetails ev={ev} />}
          </li>
        );
      })}
    </ol>
  );
}
