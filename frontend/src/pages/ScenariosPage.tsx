import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, errorMessage } from "@/api/client";
import type { Paginated, Scenario, ScenarioRun } from "@/api/types";
import { MitreChip, SeverityBadge } from "@/components/Badges";
import { PageHeader } from "@/components/Layout";
import { RUN_STATUS_LABEL, SOURCE_LABEL, fmtTime, tacticLabel, timeAgo } from "@/utils/format";
import styles from "./ScenariosPage.module.css";

const SPEEDS = [0.5, 1, 2, 5];
const ACTIVE = new Set(["pending", "running"]);

export default function ScenariosPage() {
  const qc = useQueryClient();
  const [runId, setRunId] = useState<string | null>(null);
  const [speed, setSpeed] = useState(1);
  const [error, setError] = useState<string | null>(null);

  const scenarios = useQuery({ queryKey: ["scenarios"], queryFn: () => api.get<{ items: Scenario[] }>("/scenarios") });
  const runs = useQuery({
    queryKey: ["scenario-runs"],
    queryFn: () => api.get<Paginated<ScenarioRun>>("/scenarios/runs", { page_size: 10 }),
    refetchInterval: 5000,
  });
  const run = useQuery({
    queryKey: ["scenario-run", runId],
    queryFn: () => api.get<ScenarioRun>(`/scenarios/runs/${runId}`),
    enabled: !!runId,
    // Keep polling for a few seconds after completion so late correlation alerts appear.
    refetchInterval: (q) => {
      const d = q.state.data;
      if (!d) return 1000;
      if (ACTIVE.has(d.status)) return 1000;
      return d.finished_at && Date.now() - new Date(d.finished_at).getTime() < 8000 ? 1000 : false;
    },
  });

  const start = useMutation({
    mutationFn: (id: string) => api.post<ScenarioRun>(`/scenarios/${id}/run`, { speed }),
    onSuccess: (r) => {
      setRunId(r.id);
      setError(null);
      qc.invalidateQueries({ queryKey: ["scenario-runs"] });
    },
    onError: (e) => setError(errorMessage(e)),
  });
  const cancel = useMutation({
    mutationFn: (id: string) => api.post(`/scenarios/runs/${id}/cancel`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["scenario-run", runId] }),
  });

  const activeScenario = scenarios.data?.items.find((s) => s.id === run.data?.scenario_id);
  const firedRules = new Set(run.data?.alerts?.map((a) => a.rule_name));

  return (
    <>
      <PageHeader
        title="Mô phỏng tấn công"
        subtitle="Các kịch bản tấn công theo MITRE ATT&CK (file YAML) được phát vào hệ thống như log thật. Xem hệ thống phát hiện và sinh cảnh báo ngay khi chạy."
      >
        <label className="row faint" style={{ fontSize: 12, gap: 6 }}>
          Tốc độ
          <select className="select" value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
            {SPEEDS.map((s) => <option key={s} value={s}>{s}×</option>)}
          </select>
        </label>
      </PageHeader>
      {error && <div className="error-text" style={{ marginBottom: 10 }}>{error}</div>}

      {run.data && (
        <section className={`panel ${styles.live}`}>
          <div className="row">
            <span className={styles.liveDot} data-status={run.data.status} />
            <strong>{run.data.scenario_name}</strong>
            <span className="chip">{RUN_STATUS_LABEL[run.data.status] ?? run.data.status}</span>
            <span className="faint" style={{ fontSize: 12 }}>bắt đầu {timeAgo(run.data.started_at)} bởi {run.data.started_by}</span>
            <span className="spacer" />
            {ACTIVE.has(run.data.status) && <button className="btn btn-sm btn-danger" onClick={() => cancel.mutate(run.data!.id)}>■ Dừng</button>}
            <button className="btn btn-sm btn-ghost" onClick={() => setRunId(null)}>Ẩn</button>
          </div>
          <div className="progress" style={{ margin: "12px 0 6px" }}><div style={{ width: `${Math.round(run.data.progress * 100)}%` }} /></div>
          <div className="row faint" style={{ fontSize: 12 }}>
            <span>Đã phát {run.data.events_sent} / {run.data.total_events} sự kiện</span>
            {run.data.current_step && <span>· bước: <b className="muted">{run.data.current_step}</b></span>}
            {Object.entries(run.data.variables).map(([k, v]) => <span key={k} className="chip">{k}={String(v)}</span>)}
          </div>
          <div className={styles.liveGrid}>
            <div>
              <h3 className={styles.h3}>Luật cần phát hiện được</h3>
              <ul className={styles.checklist}>
                {activeScenario?.expected_rules.map((r) => (
                  <li key={r} data-hit={firedRules.has(r)}>
                    <span>{firedRules.has(r) ? "✓" : "○"}</span>
                    {r}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <h3 className={styles.h3}>Cảnh báo đã sinh ({run.data.alerts?.length ?? 0})</h3>
              {(run.data.alerts ?? []).length === 0 &&
                (ACTIVE.has(run.data.status) ? (
                  <div className="faint">Đang chờ hệ thống phân tích…</div>
                ) : (
                  <div className="faint" style={{ fontSize: 13 }}>
                    Không có cảnh báo mới. Nếu kịch bản này vừa chạy gần đây, các luật vẫn đang trong thời gian <b>chống lặp</b>
                    (cooldown) cho cùng đối tượng (ví dụ máy <code>{String(run.data.variables.host ?? "")}</code>) nên cảnh báo trùng
                    bị chặn — đây là thiết kế để tránh spam. Có thể đợi hết thời gian chống lặp hoặc khởi động lại worker.
                  </div>
                ))}
              <div className={styles.alertList}>
                {run.data.alerts?.map((a) => (
                  <Link key={a.id} to={`/alerts?id=${a.id}`} className={styles.alertItem}>
                    <SeverityBadge severity={a.severity} />
                    <span className="truncate" style={{ flex: 1 }}>{a.rule_name}</span>
                    <span className="mono faint truncate" style={{ fontSize: 11, maxWidth: 160 }}>{a.group_value}</span>
                  </Link>
                ))}
              </div>
            </div>
          </div>
        </section>
      )}

      <div className={styles.grid}>
        {scenarios.isLoading && Array.from({ length: 4 }).map((_, i) => <div key={i} className="skeleton" style={{ height: 320 }} />)}
        {scenarios.data?.items.map((s) => (
          <article key={s.id} className={`panel ${styles.card}`}>
            <div className="row">
              <SeverityBadge severity={s.severity} />
              {s.tags.map((t) => <span key={t} className="chip">#{t}</span>)}
            </div>
            <h2 className={styles.title}>{s.name}</h2>
            <p className="faint" style={{ margin: 0, fontSize: 13 }}>{s.description}</p>
            <div className={styles.chain}>
              {s.mitre.map((m, i) => (
                <div key={m.technique} className={styles.chainItem}>
                  {i > 0 && <span className={styles.arrow}>→</span>}
                  <div>
                    <div className="faint" style={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.05em" }} title={m.tactic}>{tacticLabel(m.tactic)}</div>
                    <MitreChip technique={m.technique} />
                    <div style={{ fontSize: 11.5 }}>{m.name}</div>
                  </div>
                </div>
              ))}
            </div>
            <details>
              <summary className="faint" style={{ cursor: "pointer", fontSize: 12 }}>{s.steps_summary.length} bước · {s.total_events} sự kiện · khoảng {Math.ceil(s.estimated_seconds / speed)} giây ở tốc độ {speed}×</summary>
              <ol className={styles.steps}>
                {s.steps_summary.map((st, i) => (
                  <li key={i}>
                    <span className="chip" title={SOURCE_LABEL[st.source_type]}>{st.source_type}</span> {st.name} {st.repeat > 1 && <span className="faint">×{st.repeat}</span>}
                  </li>
                ))}
              </ol>
            </details>
            <div className="spacer" />
            <button className="btn btn-primary" disabled={start.isPending} onClick={() => start.mutate(s.id)}>▶ Chạy mô phỏng</button>
          </article>
        ))}
      </div>

      <section className="panel" style={{ marginTop: 16 }}>
        <div className="panel-title">Các lần chạy gần đây</div>
        {runs.data?.items.length ? (
          <table className="table">
            <thead><tr><th>Kịch bản</th><th>Trạng thái</th><th>Sự kiện</th><th>Bắt đầu</th><th>Người chạy</th><th /></tr></thead>
            <tbody>
              {runs.data.items.map((r) => (
                <tr key={r.id}>
                  <td>{r.scenario_name}</td>
                  <td><span className="chip">{RUN_STATUS_LABEL[r.status] ?? r.status}</span></td>
                  <td>{r.events_sent} / {r.total_events}</td>
                  <td className="faint">{fmtTime(r.started_at)}</td>
                  <td className="faint">{r.started_by}</td>
                  <td><button className="btn btn-sm btn-ghost" onClick={() => setRunId(r.id)}>Xem</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="empty">Chưa chạy kịch bản nào.</div>
        )}
      </section>
    </>
  );
}
