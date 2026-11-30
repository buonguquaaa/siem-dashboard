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
import { SEVERITIES, SEVERITY_COLOR, fmtDuration, fmtNumber, timeAgo } from "@/utils/format";
import styles from "./OverviewPage.module.css";

const RANGES = ["1h", "6h", "24h", "7d"] as const;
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
      <PageHeader title="Security Overview" subtitle="Real-time posture across all ingested telemetry and correlation alerts.">
        <div className={styles.segment}>
          {RANGES.map((r) => (
            <button key={r} className={r === range ? styles.on : ""} onClick={() => setRange(r)}>
              {r}
            </button>
          ))}
        </div>
      </PageHeader>

      {error && <div className="panel error-text">Failed to load dashboard: {String(error)}</div>}
      {isLoading || !data ? (
        <div className={styles.kpis}>
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="skeleton" style={{ height: 96 }} />
          ))}
        </div>
      ) : (
        <>
          <div className={styles.kpis}>
            <Kpi label="Total events" value={fmtNumber(data.kpis.total_events)} hint={`${fmtNumber(data.kpis.events_in_range)} in last ${range}`} />
            <Kpi label="Open alerts" value={fmtNumber(data.kpis.open_alerts)} hint={`${fmtNumber(data.kpis.alerts_in_range)} raised in ${range}`} tone="var(--accent)" />
            <Kpi label="Critical / High open" value={fmtNumber(data.kpis.critical_high_open)} hint="needs Tier-1 triage" tone="var(--sev-critical)" />
            <Kpi label="Active rules" value={`${data.kpis.active_rules} / ${data.kpis.total_rules}`} hint="threshold · sequence · aggregation" tone="var(--ok)" />
            <Kpi label="MTTA" value={fmtDuration(data.kpis.mtta_seconds)} hint="mean time to acknowledge" tone="var(--warn)" />
          </div>

          <div className={styles.grid}>
            <section className={`panel ${styles.wide}`}>
              <div className="panel-title">Event timeline by severity</div>
              <ResponsiveContainer width="100%" height={260}>
                <AreaChart data={data.timeline} margin={{ left: -16, right: 8, top: 4 }}>
                  <CartesianGrid stroke="#1e293b" vertical={false} />
                  <XAxis dataKey="t" tickFormatter={tickFmt} stroke="#6b7a90" fontSize={11} minTickGap={24} />
                  <YAxis stroke="#6b7a90" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(t) => new Date(String(t)).toLocaleString()} />
                  {[...SEVERITIES].reverse().map((s) => (
                    <Area key={s} type="monotone" dataKey={s} stackId="1" stroke={HEX[s]} fill={HEX[s]} fillOpacity={0.35} isAnimationActive={false} />
                  ))}
                </AreaChart>
              </ResponsiveContainer>
            </section>

            <section className="panel">
              <div className="panel-title">Alert severity ({range})</div>
              {data.severity_breakdown.alerts.every((s) => s.count === 0) ? (
                <div className="empty">No alerts in this range</div>
              ) : (
                <ResponsiveContainer width="100%" height={220}>
                  <PieChart>
                    <Pie data={data.severity_breakdown.alerts.filter((s) => s.count)} dataKey="count" nameKey="severity" innerRadius={55} outerRadius={85} paddingAngle={2} isAnimationActive={false}>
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
                    {s.severity}
                    <b>{fmtNumber(s.count)}</b>
                    <em className="faint">events</em>
                  </div>
                ))}
              </div>
            </section>

            <section className="panel">
              <div className="panel-title">Top attacker source IPs</div>
              {data.top_sources.length === 0 ? (
                <div className="empty">No suspicious sources yet</div>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Events</th>
                      <th>Activity</th>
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
              <div className="panel-title">MITRE ATT&amp;CK tactics ({range})</div>
              {data.mitre_tactics.length === 0 ? (
                <div className="empty">No tactics observed — run an attack scenario</div>
              ) : (
                <>
                  <ResponsiveContainer width="100%" height={Math.max(140, data.mitre_tactics.length * 30)}>
                    <BarChart data={data.mitre_tactics} layout="vertical" margin={{ left: 40, right: 16 }}>
                      <XAxis type="number" hide allowDecimals={false} />
                      <YAxis type="category" dataKey="tactic" stroke="#9aa8bc" fontSize={11} width={130} />
                      <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(56,189,248,0.06)" }} />
                      <Bar dataKey="alerts" fill="#38bdf8" radius={[0, 4, 4, 0]} isAnimationActive={false} />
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
                Recent alerts <Link to="/alerts" style={{ textTransform: "none", letterSpacing: 0 }}>View all →</Link>
              </div>
              {data.recent_alerts.length === 0 ? (
                <div className="empty">Quiet so far. Start a simulation from Attack Scenarios.</div>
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
              <div className="panel-title">Triage queue</div>
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={data.alert_status} margin={{ left: -20 }}>
                  <CartesianGrid stroke="#1e293b" vertical={false} />
                  <XAxis dataKey="status" stroke="#6b7a90" fontSize={10} tickFormatter={(s: string) => s.replace("_", " ")} />
                  <YAxis stroke="#6b7a90" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(56,189,248,0.06)" }} />
                  <Bar dataKey="count" fill="#a78bfa" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
              <div className="row faint" style={{ fontSize: 12, marginTop: 6 }}>
                Events by source:
                {Object.entries(data.events_by_source_type).map(([k, v]) => (
                  <span key={k} className="chip">
                    {k} {fmtNumber(v)}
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
