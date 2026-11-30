import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "@/api/client";
import type { DashboardSummary, Severity } from "@/api/types";
import { MitreChip, SeverityBadge, StatusBadge } from "@/components/Badges";
import { PageHeader } from "@/components/Layout";
import { SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL, SOURCE_LABEL, STATUS_LABEL, fmtDuration, fmtNumber, tacticLabel, timeAgo } from "@/utils/format";
import styles from "./OverviewPage.module.css";

const RANGES = ["1h", "6h", "24h", "7d"] as const;
const RANGE_LABEL: Record<(typeof RANGES)[number], string> = { "1h": "1 giờ", "6h": "6 giờ", "24h": "24 giờ", "7d": "7 ngày" };
// Recharts needs concrete colors (CSS variables do not resolve inside SVG fill attributes everywhere).
const HEX: Record<Severity, string> = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#3b82f6", info: "#64748b" };
const tooltipStyle = { background: "#111823", border: "1px solid #2f3f57", borderRadius: 8, fontSize: 12 };

function Kpi({ label, value, hint, tone }: { label: string; value: string; hint?: string; tone?: string }) {
  return (
    <div className={`panel ${styles.kpi}`} style={tone ? { borderTopColor: tone } : undefined}>
      <span className={styles.kpiLabel}>{label}</span>
      <span className={styles.kpiValue}>{value}</span>
      {hint && <span className="faint" style={{ fontSize: 12 }}>{hint}</span>}
    </div>
  );
}

export default function OverviewPage() {
  const [range, setRange] = useState<(typeof RANGES)[number]>("24h");
  const { data, isLoading, error } = useQuery({
    queryKey: ["dashboard", range],
    queryFn: () => api.get<DashboardSummary>("/dashboard/summary", { range }),
    refetchInterval: 15_000,
  });

  const tickFmt = (t: string) => {
    const d = new Date(t);
    return range === "7d" ? `${d.getMonth() + 1}/${d.getDate()} ${d.getHours()}h` : d.toTimeString().slice(0, 5);
  };

  return (
    <>
      <PageHeader title="Tổng quan an ninh" subtitle="Tình hình an ninh theo thời gian thực: toàn bộ log đã thu thập và các cảnh báo do hệ thống tương quan phát hiện.">
        <div className={styles.segment}>
          {RANGES.map((r) => (
            <button key={r} className={r === range ? styles.on : ""} onClick={() => setRange(r)}>
              {RANGE_LABEL[r]}
            </button>
          ))}
        </div>
      </PageHeader>

      {error && <div className="panel error-text">Không tải được dữ liệu tổng quan: {String(error)}</div>}
      {isLoading || !data ? (
        <div className={styles.kpis}>
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="skeleton" style={{ height: 96 }} />
          ))}
        </div>
      ) : (
        <>
          <div className={styles.kpis}>
            <Kpi label="Tổng số sự kiện" value={fmtNumber(data.kpis.total_events)} hint={`${fmtNumber(data.kpis.events_in_range)} trong ${RANGE_LABEL[range]} qua`} />
            <Kpi label="Cảnh báo chưa xử lý" value={fmtNumber(data.kpis.open_alerts)} hint={`${fmtNumber(data.kpis.alerts_in_range)} cảnh báo mới trong ${RANGE_LABEL[range]}`} tone="var(--accent)" />
            <Kpi label="Nghiêm trọng / Cao" value={fmtNumber(data.kpis.critical_high_open)} hint="cần analyst xử lý gấp" tone="var(--sev-critical)" />
            <Kpi label="Luật đang bật" value={`${data.kpis.active_rules} / ${data.kpis.total_rules}`} hint="ngưỡng · chuỗi · tổng hợp" tone="var(--ok)" />
            <Kpi label="Thời gian tiếp nhận TB" value={fmtDuration(data.kpis.mtta_seconds)} hint="MTTA: trung bình từ lúc có cảnh báo đến lúc được tiếp nhận" tone="var(--warn)" />
          </div>

          <div className={styles.grid}>
            <section className={`panel ${styles.wide}`}>
              <div className="panel-title">Số sự kiện theo thời gian và mức độ</div>
              <ResponsiveContainer width="100%" height={260}>
                <AreaChart data={data.timeline} margin={{ left: -16, right: 8, top: 4 }}>
                  <CartesianGrid stroke="#1e293b" vertical={false} />
                  <XAxis dataKey="t" tickFormatter={tickFmt} stroke="#6b7a90" fontSize={11} minTickGap={24} />
                  <YAxis stroke="#6b7a90" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(t) => new Date(String(t)).toLocaleString()} />
                  {[...SEVERITIES].reverse().map((s) => (
                    <Area key={s} type="monotone" dataKey={s} name={SEVERITY_LABEL[s]} stackId="1" stroke={HEX[s]} fill={HEX[s]} fillOpacity={0.35} isAnimationActive={false} />
                  ))}
                </AreaChart>
              </ResponsiveContainer>
            </section>

            <section className="panel">
              <div className="panel-title">Cảnh báo theo mức độ ({RANGE_LABEL[range]})</div>
              {data.severity_breakdown.alerts.every((s) => s.count === 0) ? (
                <div className="empty">Không có cảnh báo trong khoảng thời gian này</div>
              ) : (
                <ResponsiveContainer width="100%" height={220}>
                  <PieChart>
                    <Pie data={data.severity_breakdown.alerts.filter((s) => s.count).map((s) => ({ ...s, label: SEVERITY_LABEL[s.severity] }))} dataKey="count" nameKey="label" innerRadius={55} outerRadius={85} paddingAngle={2} isAnimationActive={false}>
                      {data.severity_breakdown.alerts.filter((s) => s.count).map((s) => (
                        <Cell key={s.severity} fill={HEX[s.severity]} stroke="none" />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={tooltipStyle} />
                  </PieChart>
                </ResponsiveContainer>
              )}
              <div className={styles.legend}>
                {data.severity_breakdown.events.map((s) => (
                  <div key={s.severity}>
                    <span style={{ background: SEVERITY_COLOR[s.severity] }} />
                    {SEVERITY_LABEL[s.severity]}
                    <b>{fmtNumber(s.count)}</b>
                    <em className="faint">sự kiện</em>
                  </div>
                ))}
              </div>
            </section>

            <section className="panel">
              <div className="panel-title">IP nghi tấn công nhiều nhất</div>
              {data.top_sources.length === 0 ? (
                <div className="empty">Chưa có IP đáng ngờ</div>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>IP nguồn</th>
                      <th>Sự kiện</th>
                      <th>Hoạt động</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_sources.map((s) => (
                      <tr key={s.source_ip}>
                        <td>
                          <Link className="mono" to={`/logs?source_ip=${encodeURIComponent(s.source_ip)}`}>
                            {s.source_ip}
                          </Link>
                        </td>
                        <td>
                          <div className={styles.barCell}>
                            <div style={{ width: `${(s.events / data.top_sources[0].events) * 100}%` }} />
                            <span>{fmtNumber(s.events)}</span>
                          </div>
                        </td>
                        <td className="faint truncate" style={{ maxWidth: 200, fontSize: 12 }} title={s.event_types.join(", ")}>
                          {s.event_types.join(", ")}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>

            <section className="panel">
              <div className="panel-title">Giai đoạn tấn công MITRE ATT&amp;CK ({RANGE_LABEL[range]})</div>
              {data.mitre_tactics.length === 0 ? (
                <div className="empty">Chưa ghi nhận — hãy chạy thử một kịch bản tấn công</div>
              ) : (
                <>
                  <ResponsiveContainer width="100%" height={Math.max(140, data.mitre_tactics.length * 30)}>
                    <BarChart data={data.mitre_tactics.map((t) => ({ ...t, label: tacticLabel(t.tactic) }))} layout="vertical" margin={{ left: 40, right: 16 }}>
                      <XAxis type="number" hide allowDecimals={false} />
                      <YAxis type="category" dataKey="label" stroke="#9aa8bc" fontSize={11} width={150} />
                      <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(56,189,248,0.06)" }} />
                      <Bar dataKey="alerts" name="Cảnh báo" fill="#38bdf8" radius={[0, 4, 4, 0]} isAnimationActive={false} />
                    </BarChart>
                  </ResponsiveContainer>
                  <div className="row" style={{ marginTop: 8 }}>
                    {[...new Set(data.mitre_tactics.flatMap((t) => t.techniques))].slice(0, 14).map((t) => (
                      <MitreChip key={t} technique={t} />
                    ))}
                  </div>
                </>
              )}
            </section>

            <section className="panel">
              <div className="panel-title">
                Cảnh báo gần đây <Link to="/alerts" style={{ textTransform: "none", letterSpacing: 0 }}>Xem tất cả →</Link>
              </div>
              {data.recent_alerts.length === 0 ? (
                <div className="empty">Chưa có gì. Hãy vào “Mô phỏng tấn công” để chạy thử.</div>
              ) : (
                <div className={styles.recent}>
                  {data.recent_alerts.map((a) => (
                    <Link key={a.id} to={`/alerts?id=${a.id}`} className={styles.recentItem}>
                      <SeverityBadge severity={a.severity} />
                      <div className="truncate" style={{ flex: 1 }}>
                        <strong>{a.rule_name}</strong>
                        <div className="mono faint truncate" style={{ fontSize: 11.5 }}>{a.group_value}</div>
                      </div>
                      <div style={{ textAlign: "right" }}>
                        <StatusBadge status={a.status} />
                        <div className="faint" style={{ fontSize: 11 }}>{timeAgo(a.created_at)}</div>
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </section>

            <section className="panel">
              <div className="panel-title">Cảnh báo theo trạng thái xử lý</div>
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={data.alert_status.map((s) => ({ ...s, label: STATUS_LABEL[s.status] }))} margin={{ left: -20 }}>
                  <CartesianGrid stroke="#1e293b" vertical={false} />
                  <XAxis dataKey="label" stroke="#6b7a90" fontSize={10} interval={0} />
                  <YAxis stroke="#6b7a90" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(56,189,248,0.06)" }} />
                  <Bar dataKey="count" name="Số cảnh báo" fill="#a78bfa" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
              <div className="row faint" style={{ fontSize: 12, marginTop: 6 }}>
                Sự kiện theo nguồn:
                {Object.entries(data.events_by_source_type).map(([k, v]) => (
                  <span key={k} className="chip">
                    {SOURCE_LABEL[k] ?? k}: {fmtNumber(v)}
                  </span>
                ))}
              </div>
            </section>
          </div>
        </>
      )}
    </>
  );
}
