import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api, errorMessage } from "@/api/client";
import type { Rule, RuleType } from "@/api/types";
import { MitreChip, SeverityBadge } from "@/components/Badges";
import { Drawer } from "@/components/Drawer";
import { PageHeader } from "@/components/Layout";
import { useAuth } from "@/store/auth";
import { fmtNumber, timeAgo } from "@/utils/format";
import { RuleEditor } from "./RuleEditor";
import styles from "./RulesPage.module.css";

const TYPE_HINT: Record<RuleType, string> = {
  threshold: "count ≥ N",
  sequence: "A → B → C",
  aggregation: "distinct ≥ N",
};

function describe(r: Rule): string {
  const d = r.definition;
  const win = r.window_seconds >= 60 ? `${Math.round(r.window_seconds / 60)}m` : `${r.window_seconds}s`;
  if (r.rule_type === "threshold") return `≥ ${d.count} events / ${win} per ${r.group_by.join("+")}`;
  if (r.rule_type === "aggregation") return `≥ ${d.threshold} distinct ${d.target_field} / ${win} per ${r.group_by.join("+")}`;
  return `${(d.steps ?? []).map((s) => s.name + ((s.min_count ?? 1) > 1 ? `×${s.min_count}` : "")).join(" → ")} within ${win} per ${r.group_by.join("+")}`;
}

export default function RulesPage() {
  const qc = useQueryClient();
  const isAdmin = useAuth((s) => s.user?.role === "admin");
  const [type, setType] = useState<"" | RuleType>("");
  const [search, setSearch] = useState("");
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const rules = useQuery({ queryKey: ["rules"], queryFn: () => api.get<{ items: Rule[] }>("/rules") });
  const toggle = useMutation({
    mutationFn: (id: string) => api.post<Rule>(`/rules/${id}/toggle`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["rules"] }),
    onError: (e) => setError(errorMessage(e)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.del(`/rules/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["rules"] }),
    onError: (e) => setError(errorMessage(e)),
  });

  const items = useMemo(
    () =>
      (rules.data?.items ?? []).filter(
        (r) => (!type || r.rule_type === type) && (!search || `${r.name} ${r.description} ${r.mitre_techniques.join(" ")}`.toLowerCase().includes(search.toLowerCase())),
      ),
    [rules.data, type, search],
  );
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const r of rules.data?.items ?? []) c[r.rule_type] = (c[r.rule_type] ?? 0) + 1;
    return c;
  }, [rules.data]);

  return (
    <>
      <PageHeader title="Correlation Rules" subtitle="Detection content evaluated by the correlation worker in real time. Changes hot-reload within seconds — no restart.">
        <input className="input" placeholder="Search name, technique…" value={search} onChange={(e) => setSearch(e.target.value)} style={{ width: 220 }} />
        {isAdmin && <button className="btn btn-primary" onClick={() => setEditing("new")}>+ New rule</button>}
      </PageHeader>

      <div className="row" style={{ marginBottom: 12 }}>
        {(["", "threshold", "sequence", "aggregation"] as const).map((t) => (
          <button key={t || "all"} className={`btn btn-sm ${type === t ? styles.on : ""}`} onClick={() => setType(t)}>
            {t || "All"} <span className="faint">{t ? counts[t] ?? 0 : rules.data?.items.length ?? 0}</span>
          </button>
        ))}
        {!isAdmin && <span className="faint" style={{ fontSize: 12, marginLeft: 8 }}>Read-only (analyst role) — you can still dry-run rules.</span>}
      </div>
      {error && <div className="error-text" style={{ marginBottom: 8 }}>{error}</div>}

      <div className={styles.list}>
        {rules.isLoading && Array.from({ length: 4 }).map((_, i) => <div key={i} className="skeleton" style={{ height: 92 }} />)}
        {items.map((r) => (
          <article key={r.id} className={`panel ${styles.card} ${r.enabled ? "" : styles.disabled}`}>
            <label className="switch" title={isAdmin ? "Enable / disable" : "Admin only"}>
              <input type="checkbox" checked={r.enabled} disabled={!isAdmin || toggle.isPending} onChange={() => toggle.mutate(r.id)} />
              <span />
            </label>
            <div className={styles.cardBody}>
              <div className="row">
                <strong>{r.name}</strong>
                <span className={styles.type} data-type={r.rule_type}>{r.rule_type} · {TYPE_HINT[r.rule_type]}</span>
                <SeverityBadge severity={r.severity} />
                {r.is_builtin && <span className="chip">built-in</span>}
              </div>
              <div className="faint" style={{ fontSize: 13 }}>{r.description}</div>
              <div className="row" style={{ gap: 6 }}>
                <code className={styles.logic}>{describe(r)}</code>
                {r.mitre_techniques.map((t) => <MitreChip key={t} technique={t} />)}
              </div>
            </div>
            <div className={styles.cardSide}>
              <div><b>{fmtNumber(r.trigger_count)}</b> alerts</div>
              <div className="faint" style={{ fontSize: 12 }}>{r.last_triggered_at ? `last ${timeAgo(r.last_triggered_at)}` : "never fired"}</div>
              <div className="row" style={{ justifyContent: "flex-end" }}>
                <button className="btn btn-sm" onClick={() => setEditing(r)}>{isAdmin ? "Edit / Test" : "View / Test"}</button>
                {isAdmin && (
                  <button className="btn btn-sm btn-danger" onClick={() => window.confirm(`Delete rule "${r.name}"? This cannot be undone.`) && remove.mutate(r.id)}>
                    Delete
                  </button>
                )}
              </div>
            </div>
          </article>
        ))}
        {rules.data && items.length === 0 && <div className="empty">No rules match.</div>}
      </div>

      <Drawer open={editing !== null} onClose={() => setEditing(null)} width={820} title={editing === "new" ? "New correlation rule" : editing ? editing.name : ""}>
        {editing !== null && (
          <RuleEditor
            key={editing === "new" ? "new" : editing.id}
            rule={editing === "new" ? null : editing}
            readOnly={!isAdmin}
            onCancel={() => setEditing(null)}
            onSaved={() => {
              qc.invalidateQueries({ queryKey: ["rules"] });
              setEditing(null);
            }}
          />
        )}
      </Drawer>
    </>
  );
}
