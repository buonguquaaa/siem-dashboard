import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, errorMessage } from "@/api/client";
import type { Alert, AlertStatus, LogEvent, Paginated, Severity } from "@/api/types";
import { MitreChip, SeverityBadge, StatusBadge } from "@/components/Badges";
import { Drawer } from "@/components/Drawer";
import { EventTimeline } from "@/components/EventTimeline";
import { PageHeader } from "@/components/Layout";
import { Pagination } from "@/components/Pagination";
import { useLive } from "@/store/live";
import { SEVERITIES, STATUSES, STATUS_LABEL, fmtTime, timeAgo } from "@/utils/format";
import styles from "./AlertsPage.module.css";

const STATUS_FILTERS: { key: string; label: string }[] = [
  { key: "open", label: "Open" },
  ...STATUSES.map((s) => ({ key: s, label: STATUS_LABEL[s] })),
  { key: "", label: "All" },
];

const TRANSITION_STYLE: Partial<Record<AlertStatus, string>> = {
  acknowledged: "btn",
  investigating: "btn",
  resolved: "btn btn-primary",
  false_positive: "btn btn-danger",
};

export default function AlertsPage() {
  const [params, setParams] = useSearchParams();
  const [status, setStatus] = useState("open");
  const [severity, setSeverity] = useState<Severity[]>([]);
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const selectedId = params.get("id");
  const feed = useLive((s) => s.feed);
  const markSeen = useLive((s) => s.markSeen);

  useEffect(() => markSeen(), [markSeen, feed.length]);

  const alerts = useQuery({
    queryKey: ["alerts", { status, severity, q, page }],
    queryFn: () => api.get<Paginated<Alert>>("/alerts", { status, severity, q, page, page_size: 25 }),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });

  const freshIds = new Set(feed.slice(0, 20).map((a) => a.id));
  const select = (id: string | null) => {
    const next = new URLSearchParams(params);
    if (id) next.set("id", id);
    else next.delete("id");
    setParams(next, { replace: true });
  };

  return (
    <>
      <PageHeader title="Live Alerts & Triage" subtitle="Alerts stream in over SSE as the correlation engine fires. Acknowledge, investigate, document and close.">
        <input className="input" placeholder="Search rule, entity, summary…" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} style={{ width: 260 }} />
      </PageHeader>

      <div className={`panel ${styles.filters}`}>
        <div className="row">
          {STATUS_FILTERS.map((f) => (
            <button key={f.key || "all"} className={`btn btn-sm ${status === f.key ? styles.on : ""}`} onClick={() => { setStatus(f.key); setPage(1); }}>
              {f.label}
            </button>
          ))}
        </div>
        <div className="row">
          {SEVERITIES.map((s) => (
            <label key={s} className={styles.sevToggle} data-on={severity.includes(s)}>
              <input
                type="checkbox"
                checked={severity.includes(s)}
                onChange={() => { setSeverity((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s])); setPage(1); }}
              />
              <SeverityBadge severity={s} />
            </label>
          ))}
        </div>
      </div>

      <div className="table-wrap" style={{ marginTop: 12 }}>
        <table className="table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Alert</th>
              <th>Entity</th>
              <th>MITRE</th>
              <th>Events</th>
              <th>Status</th>
              <th>Assignee</th>
              <th>Raised</th>
            </tr>
          </thead>
          <tbody>
            {alerts.isLoading &&
              Array.from({ length: 6 }).map((_, i) => (
                <tr key={i}>
                  <td colSpan={8}><div className="skeleton" style={{ height: 18 }} /></td>
                </tr>
              ))}
            {alerts.data?.items.map((a) => (
              <tr key={a.id} className={`clickable ${selectedId === a.id ? "selected" : ""} ${freshIds.has(a.id) ? styles.fresh : ""}`} onClick={() => select(a.id)}>
                <td><SeverityBadge severity={a.severity} /></td>
                <td style={{ maxWidth: 320 }}>
                  <strong className="truncate" style={{ display: "block" }}>{a.rule_name}</strong>
                  <span className="faint truncate" style={{ display: "block", fontSize: 12 }}>{a.summary}</span>
                </td>
                <td className="mono" style={{ fontSize: 12 }}>
                  <span className="faint">{a.group_by.join("+")}=</span>
                  {a.group_value}
                </td>
                <td><div className="row" style={{ gap: 4 }}>{a.mitre_techniques.slice(0, 2).map((t) => <MitreChip key={t} technique={t} />)}</div></td>
                <td style={{ fontVariantNumeric: "tabular-nums" }}>{a.event_count}</td>
                <td><StatusBadge status={a.status} /></td>
                <td className="faint">{a.assignee ?? "—"}</td>
                <td className="faint" title={fmtTime(a.created_at)} style={{ whiteSpace: "nowrap" }}>{timeAgo(a.created_at)}</td>
              </tr>
            ))}
            {alerts.data && alerts.data.items.length === 0 && (
              <tr><td colSpan={8}><div className="empty">No alerts match these filters.</div></td></tr>
            )}
          </tbody>
        </table>
      </div>
      {alerts.data && <Pagination page={alerts.data.page} pages={alerts.data.pages} total={alerts.data.total} onPage={setPage} />}

      {selectedId && <AlertDrawer id={selectedId} onClose={() => select(null)} />}
    </>
  );
}

function AlertDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const alert = useQuery({ queryKey: ["alert", id], queryFn: () => api.get<Alert>(`/alerts/${id}`) });
  const events = useQuery({
    queryKey: ["alert", id, "events"],
    queryFn: () => api.get<{ items: LogEvent[]; total: number }>(`/alerts/${id}/events`),
  });

  const onDone = (a: Alert) => {
    qc.setQueryData(["alert", id], a);
    qc.invalidateQueries({ queryKey: ["alerts"] });
    qc.invalidateQueries({ queryKey: ["dashboard"] });
    setError(null);
  };
  const transition = useMutation({
    mutationFn: (status: AlertStatus) => api.post<Alert>(`/alerts/${id}/status`, { status, note: note.trim() || undefined }),
    onSuccess: (a) => { onDone(a); setNote(""); },
    onError: (e) => setError(errorMessage(e)),
  });
  const addNote = useMutation({
    mutationFn: () => api.post<Alert>(`/alerts/${id}/notes`, { text: note.trim() }),
    onSuccess: (a) => { qc.setQueryData(["alert", id], (old: Alert | undefined) => ({ ...old, ...a })); setNote(""); },
    onError: (e) => setError(errorMessage(e)),
  });

  const exportReport = async (format: "markdown" | "json") => {
    setExporting(true);
    try {
      await api.download(`/alerts/${id}/report?format=${format}`, `incident-${id}.${format === "json" ? "json" : "md"}`);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setExporting(false);
    }
  };

  const a = alert.data;
  return (
    <Drawer
      open
      onClose={onClose}
      title={a?.rule_name ?? "Loading…"}
      subtitle={a && (<><SeverityBadge severity={a.severity} /><StatusBadge status={a.status} /><span className="chip">{a.rule_type}</span><span className="faint" style={{ fontSize: 12 }}>#{a.id}</span></>)}
      actions={
        <div className="row">
          <button className="btn btn-sm" disabled={exporting} onClick={() => exportReport("markdown")}>⇩ Report .md</button>
          <button className="btn btn-sm" disabled={exporting} onClick={() => exportReport("json")}>⇩ .json</button>
        </div>
      }
    >
      {alert.error && <div className="error-text">{errorMessage(alert.error)}</div>}
      {a && (
        <div className={styles.drawerGrid}>
          <section>
            <p className={styles.summary}>{a.summary}</p>
            <dl className={styles.meta}>
              <div><dt>Entity</dt><dd className="mono">{a.group_by.join("+")} = {a.group_value}</dd></div>
              <div><dt>Matched events</dt><dd>{a.event_count}</dd></div>
              <div><dt>First event</dt><dd>{fmtTime(a.first_event_at)}</dd></div>
              <div><dt>Last event</dt><dd>{fmtTime(a.last_event_at)}</dd></div>
              <div><dt>Raised</dt><dd>{fmtTime(a.created_at)}</dd></div>
              <div><dt>Assignee</dt><dd>{a.assignee ?? "unassigned"}</dd></div>
              <div><dt>Tactics</dt><dd>{a.mitre_tactics.join(", ") || "—"}</dd></div>
              <div><dt>Techniques</dt><dd className="row" style={{ gap: 4 }}>{a.mitre_techniques.map((t) => <MitreChip key={t} technique={t} />)}</dd></div>
            </dl>
          </section>

          <section className="panel">
            <div className="panel-title">Triage</div>
            <textarea className="input" rows={3} placeholder="Analyst notes — findings, containment steps, escalation…" value={note} onChange={(e) => setNote(e.target.value)} style={{ width: "100%" }} maxLength={5000} />
            <div className="row" style={{ marginTop: 10 }}>
              {(a.allowed_transitions ?? []).map((s) => (
                <button key={s} className={`${TRANSITION_STYLE[s] ?? "btn"} btn-sm`} disabled={transition.isPending} onClick={() => transition.mutate(s)}>
                  → {STATUS_LABEL[s]}
                </button>
              ))}
              <span className="spacer" />
              <button className="btn btn-sm" disabled={!note.trim() || addNote.isPending} onClick={() => addNote.mutate()}>Add note</button>
            </div>
            {error && <div className="error-text" style={{ marginTop: 8 }}>{error}</div>}
          </section>

          <section className={styles.twoCol}>
            <div>
              <h3 className={styles.h3}>Analyst notes ({a.analyst_notes.length})</h3>
              {a.analyst_notes.length === 0 && <div className="faint">No notes yet.</div>}
              {[...a.analyst_notes].reverse().map((n, i) => (
                <div key={i} className={styles.note}>
                  <div className="row" style={{ fontSize: 12 }}><strong>{n.author}</strong><span className="faint">{fmtTime(n.created_at)}</span></div>
                  <div style={{ whiteSpace: "pre-wrap" }}>{n.text}</div>
                </div>
              ))}
            </div>
            <div>
              <h3 className={styles.h3}>Status history</h3>
              <ul className={styles.history}>
                {a.status_history.map((h, i) => (
                  <li key={i}>
                    <StatusBadge status={h.to} />
                    <span className="faint" style={{ fontSize: 12 }}>by {h.actor} · {fmtTime(h.at)}</span>
                  </li>
                ))}
              </ul>
            </div>
          </section>

          <section>
            <h3 className={styles.h3}>Event timeline ({events.data?.items.length ?? "…"})</h3>
            {events.isLoading ? <div className="skeleton" style={{ height: 120 }} /> : <EventTimeline events={events.data?.items ?? []} />}
          </section>
        </div>
      )}
    </Drawer>
  );
}
