import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { api, errorMessage } from "@/api/client";
import type { ImportResult, LogEvent, Paginated } from "@/api/types";
import { MitreChip, SeverityBadge } from "@/components/Badges";
import { Drawer, Modal } from "@/components/Drawer";
import { EventDetails } from "@/components/EventTimeline";
import { PageHeader } from "@/components/Layout";
import { Pagination } from "@/components/Pagination";
import { SEVERITIES, SOURCE_TYPES, fmtNumber, fmtTime } from "@/utils/format";
import styles from "./LogsPage.module.css";

interface Filters {
  q: string;
  source_type: string;
  severity: string;
  source_ip: string;
  username: string;
  hostname: string;
  start: string;
  end: string;
}

const EMPTY: Filters = { q: "", source_type: "", severity: "", source_ip: "", username: "", hostname: "", start: "", end: "" };
const toIso = (local: string) => (local ? new Date(local).toISOString() : undefined);

export default function LogsPage() {
  const [params] = useSearchParams();
  const initial = { ...EMPTY, source_ip: params.get("source_ip") ?? "", username: params.get("username") ?? "", hostname: params.get("hostname") ?? "" };
  const [draft, setDraft] = useState<Filters>(initial);
  const [filters, setFilters] = useState<Filters>(initial);
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<LogEvent | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);

  const logs = useQuery({
    queryKey: ["logs", filters, page],
    queryFn: () =>
      api.get<Paginated<LogEvent>>("/logs", { ...filters, start: toIso(filters.start), end: toIso(filters.end), page, page_size: 50 }),
    placeholderData: keepPreviousData,
    refetchInterval: autoRefresh ? 5000 : false,
  });

  const detail = useQuery({
    queryKey: ["log", selected?.id],
    queryFn: () => api.get<LogEvent>(`/logs/${selected!.id}`),
    enabled: !!selected,
  });

  const apply = (e?: FormEvent) => {
    e?.preventDefault();
    setFilters(draft);
    setPage(1);
  };
  const set = (k: keyof Filters) => (e: { target: { value: string } }) => setDraft((d) => ({ ...d, [k]: e.target.value }));

  return (
    <>
      <PageHeader title="Log Explorer" subtitle="Search normalized events from every source. Import real auth.log / Suricata eve.json files to replay them through the pipeline.">
        <label className="row faint" style={{ fontSize: 12, gap: 6 }}>
          <span className="switch"><input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} /><span /></span>
          Auto-refresh
        </label>
        <button className="btn btn-primary" onClick={() => setImportOpen(true)}>⇪ Import log file</button>
      </PageHeader>

      <form className={`panel ${styles.filters}`} onSubmit={apply}>
        <input className="input" style={{ gridColumn: "span 2" }} placeholder="Keyword (raw message, user, host, event type, IP)…" value={draft.q} onChange={set("q")} />
        <select className="select" value={draft.source_type} onChange={set("source_type")} aria-label="Source type">
          <option value="">All sources</option>
          {SOURCE_TYPES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className="select" value={draft.severity} onChange={set("severity")} aria-label="Severity">
          <option value="">All severities</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <input className="input" placeholder="Source IP" value={draft.source_ip} onChange={set("source_ip")} />
        <input className="input" placeholder="Username" value={draft.username} onChange={set("username")} />
        <input className="input" placeholder="Hostname" value={draft.hostname} onChange={set("hostname")} />
        <label className="field"><span>From</span><input className="input" type="datetime-local" value={draft.start} onChange={set("start")} /></label>
        <label className="field"><span>To</span><input className="input" type="datetime-local" value={draft.end} onChange={set("end")} /></label>
        <div className="row" style={{ alignSelf: "end" }}>
          <button className="btn btn-primary" type="submit">Search</button>
          <button className="btn btn-ghost" type="button" onClick={() => { setDraft(EMPTY); setFilters(EMPTY); setPage(1); }}>Reset</button>
        </div>
      </form>

      <div className="table-wrap" style={{ marginTop: 12 }}>
        <table className="table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Sev</th>
              <th>Source</th>
              <th>Event</th>
              <th>Src → Dst</th>
              <th>User</th>
              <th>Host</th>
              <th>MITRE</th>
              <th>Message</th>
            </tr>
          </thead>
          <tbody>
            {logs.isLoading &&
              Array.from({ length: 8 }).map((_, i) => (
                <tr key={i}><td colSpan={9}><div className="skeleton" style={{ height: 16 }} /></td></tr>
              ))}
            {logs.data?.items.map((ev) => (
              <tr key={ev.id} className={`clickable ${selected?.id === ev.id ? "selected" : ""}`} onClick={() => setSelected(ev)}>
                <td className="mono" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{fmtTime(ev.timestamp)}</td>
                <td><SeverityBadge severity={ev.severity} /></td>
                <td><span className="chip">{ev.source_type}</span></td>
                <td style={{ whiteSpace: "nowrap" }}>{ev.event_type}</td>
                <td className="mono" style={{ fontSize: 12, whiteSpace: "nowrap" }}>
                  {ev.source_ip ?? "—"}
                  {(ev.dest_ip || ev.dest_port) && <span className="faint"> → {ev.dest_ip ?? ""}{ev.dest_port ? `:${ev.dest_port}` : ""}</span>}
                </td>
                <td>{ev.username ?? <span className="faint">—</span>}</td>
                <td>{ev.hostname ?? <span className="faint">—</span>}</td>
                <td>{ev.mitre_technique ? <MitreChip technique={ev.mitre_technique} /> : <span className="faint">—</span>}</td>
                <td className="mono truncate faint" style={{ maxWidth: 360, fontSize: 12 }} title={ev.raw_message ?? ""}>{ev.raw_message}</td>
              </tr>
            ))}
            {logs.data?.items.length === 0 && <tr><td colSpan={9}><div className="empty">No events match. Try importing <code>sample_logs/auth.log</code>.</div></td></tr>}
          </tbody>
        </table>
      </div>
      {logs.data && <Pagination page={logs.data.page} pages={logs.data.pages} total={logs.data.total} onPage={setPage} />}

      <Drawer
        open={!!selected}
        onClose={() => setSelected(null)}
        width={680}
        title={selected ? `${selected.event_type}` : ""}
        subtitle={selected && (<><SeverityBadge severity={selected.severity} /><span className="chip">{selected.source_type}</span><span className="faint mono" style={{ fontSize: 12 }}>{fmtTime(selected.timestamp)}</span></>)}
      >
        {selected && (
          <>
            {selected.raw_message && <pre style={{ marginBottom: 12 }}>{selected.raw_message}</pre>}
            <EventDetails ev={detail.data ?? selected} />
            {detail.data?.raw !== undefined && (
              <>
                <div className="faint" style={{ fontSize: 11, margin: "12px 0 4px" }}>raw (original payload)</div>
                <pre>{typeof detail.data.raw === "string" ? detail.data.raw : JSON.stringify(detail.data.raw, null, 2)}</pre>
              </>
            )}
          </>
        )}
      </Drawer>

      <ImportModal open={importOpen} onClose={() => setImportOpen(false)} />
    </>
  );
}

function ImportModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [format, setFormat] = useState("auto");
  const [year, setYear] = useState(String(new Date().getFullYear()));
  const [drag, setDrag] = useState(false);

  const mutation = useMutation({
    mutationFn: () => {
      const fd = new FormData();
      fd.append("file", file!);
      fd.append("format", format);
      fd.append("year", year);
      return api.upload<ImportResult>("/logs/import-file", fd);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["logs"] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  useEffect(() => {
    if (!open) {
      setFile(null);
      mutation.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  return (
    <Modal open={open} onClose={onClose} title="Import log file">
      <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div
          className={styles.drop}
          data-drag={drag}
          onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => { e.preventDefault(); setDrag(false); setFile(e.dataTransfer.files[0] ?? null); }}
          onClick={() => fileRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => e.key === "Enter" && fileRef.current?.click()}
        >
          <input ref={fileRef} type="file" hidden accept=".log,.json,.txt,.ndjson,text/plain,application/json" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          {file ? (
            <><strong>{file.name}</strong><span className="faint">{(file.size / 1024).toFixed(1)} KB</span></>
          ) : (
            <><strong>Drop a file or click to browse</strong><span className="faint">Linux auth.log / secure · Suricata eve.json · iptables/UFW · NDJSON — max 20 MB</span></>
          )}
        </div>
        <div className="row" style={{ alignItems: "end" }}>
          <label className="field" style={{ flex: 1 }}>
            <span>Format</span>
            <select className="select" value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="auto">Auto-detect</option>
              <option value="auth_log">Linux auth.log (syslog)</option>
              <option value="eve_json">Suricata eve.json</option>
              <option value="iptables">iptables / UFW</option>
              <option value="ndjson">NDJSON (with source_type)</option>
            </select>
          </label>
          <label className="field" style={{ width: 120 }}>
            <span>Year (syslog)</span>
            <input className="input" value={year} onChange={(e) => setYear(e.target.value.replace(/\D/g, "").slice(0, 4))} />
          </label>
        </div>
        <p className="hint" style={{ margin: 0 }}>
          syslog lines carry no year — it is used to build timestamps. Imported events are correlated on their original timestamps, so historical attacks still raise alerts.
        </p>
        {mutation.error && <div className="error-text">{errorMessage(mutation.error)}</div>}
        {mutation.data && (
          <div className={styles.result}>
            <div><b>{fmtNumber(mutation.data.accepted)}</b> accepted</div>
            <div><b>{fmtNumber(mutation.data.rejected)}</b> rejected</div>
            <div>format <b>{mutation.data.detected_format}</b></div>
            {mutation.data.errors.length > 0 && (
              <details style={{ gridColumn: "1 / -1" }}>
                <summary className="faint">First errors</summary>
                <pre>{mutation.data.errors.map((e) => `#${e.index}: ${e.error}`).join("\n")}</pre>
              </details>
            )}
          </div>
        )}
        <div className="row" style={{ justifyContent: "flex-end" }}>
          <button className="btn btn-ghost" onClick={onClose}>Close</button>
          <button className="btn btn-primary" disabled={!file || mutation.isPending} onClick={() => mutation.mutate()}>
            {mutation.isPending ? "Importing…" : "Import & correlate"}
          </button>
        </div>
      </div>
    </Modal>
  );
}
