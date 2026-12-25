import { useMutation } from "@tanstack/react-query";
import { useState, type ComponentProps } from "react";
import { api, errorMessage } from "@/api/client";
import type { Condition, DryRunResult, Rule, RuleInput, RuleType, SequenceStep } from "@/api/types";
import { SEVERITIES, SEVERITY_LABEL, fmtNumber, fmtTime } from "@/utils/format";
import styles from "./RulesPage.module.css";

const OPS = ["eq", "ne", "in", "not_in", "contains", "not_contains", "regex", "startswith", "endswith", "gt", "gte", "lt", "lte", "exists", "not_exists", "in_cidr", "not_in_cidr"];
const LIST_OPS = new Set(["in", "not_in", "in_cidr", "not_in_cidr"]);
const NUM_OPS = new Set(["gt", "gte", "lt", "lte"]);
export const COMMON_FIELDS = [
  "event_type", "source_type", "severity", "action", "source_ip", "dest_ip", "source_port", "dest_port", "protocol",
  "hostname", "username", "mitre_tactic", "mitre_technique", "tags", "raw_message",
  "normalized.query", "normalized.base_domain", "normalized.subdomain", "normalized.query_length", "normalized.signature",
  "normalized.signature_id", "normalized.command_line", "normalized.process_name", "normalized.target_user", "normalized.domain",
];

export const BLANK_RULE: RuleInput = {
  name: "",
  description: "",
  rule_type: "threshold",
  severity: "medium",
  enabled: true,
  group_by: ["source_ip"],
  window_seconds: 300,
  cooldown_seconds: 300,
  mitre_tactics: [],
  mitre_techniques: [],
  definition: { conditions: [{ field: "event_type", op: "eq", value: "login_failure" }], count: 10 },
};

const DEFAULT_DEFINITIONS: Record<RuleType, RuleInput["definition"]> = {
  threshold: { conditions: [{ field: "event_type", op: "eq", value: "login_failure" }], count: 10 },
  aggregation: { conditions: [{ field: "source_type", op: "eq", value: "firewall" }], target_field: "dest_port", threshold: 15 },
  sequence: {
    steps: [
      { name: "step_1", conditions: [{ field: "event_type", op: "eq", value: "login_failure" }], min_count: 3 },
      { name: "step_2", conditions: [{ field: "event_type", op: "eq", value: "login_success" }], min_count: 1 },
    ],
  },
};

const isNested = (cs: Condition[] | undefined) => (cs ?? []).some((c) => c.any || c.all);
const csv = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);

/** Comma-separated list input. Keeps the raw text while typing: re-joining the parsed list on
 *  every keystroke would drop the trailing comma or space, so a second item could never be typed. */
function CsvInput({ value, onChange, ...rest }: Omit<ComponentProps<"input">, "value" | "onChange"> & { value: string[]; onChange: (v: string[]) => void }) {
  const [text, setText] = useState(() => value.join(", "));
  const inSync = JSON.stringify(csv(text)) === JSON.stringify(value.map(String));
  return (
    <input
      {...rest}
      value={inSync ? text : value.join(", ")}
      onChange={(e) => {
        setText(e.target.value);
        onChange(csv(e.target.value));
      }}
      onBlur={() => setText(value.join(", "))}
    />
  );
}

function valueToText(c: Condition): string {
  if (Array.isArray(c.value)) return c.value.join(", ");
  return c.value === undefined || c.value === null ? "" : String(c.value);
}

function textToValue(op: string, text: string): unknown {
  if (op === "exists" || op === "not_exists") return undefined;
  if (LIST_OPS.has(op)) return csv(text);
  if (NUM_OPS.has(op)) return text === "" ? "" : Number(text);
  return text;
}

function ConditionList({ value, onChange }: { value: Condition[]; onChange: (c: Condition[]) => void }) {
  const update = (i: number, patch: Partial<Condition>) => onChange(value.map((c, j) => (j === i ? { ...c, ...patch } : c)));
  return (
    <div className={styles.conds}>
      {value.map((c, i) => (
        <div key={i} className={styles.condRow}>
          <input className="input mono" list="rule-fields" placeholder="trường" value={c.field ?? ""} onChange={(e) => update(i, { field: e.target.value })} />
          <select
            className="select"
            value={c.op ?? "eq"}
            onChange={(e) => update(i, { op: e.target.value, value: textToValue(e.target.value, valueToText(c)) })}
          >
            {OPS.map((o) => <option key={o}>{o}</option>)}
          </select>
          {LIST_OPS.has(c.op ?? "") ? (
            <CsvInput className="input mono" placeholder="a, b, c" value={csv(valueToText(c))} onChange={(v) => update(i, { value: v })} />
          ) : (
            <input
              className="input mono"
              placeholder="giá trị"
              disabled={c.op === "exists" || c.op === "not_exists"}
              value={valueToText(c)}
              onChange={(e) => update(i, { value: textToValue(c.op ?? "eq", e.target.value) })}
            />
          )}
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => onChange(value.filter((_, j) => j !== i))} aria-label="Xóa điều kiện">✕</button>
        </div>
      ))}
      <button type="button" className="btn btn-sm" style={{ alignSelf: "flex-start" }} onClick={() => onChange([...value, { field: "event_type", op: "eq", value: "" }])}>
        + điều kiện
      </button>
    </div>
  );
}

export function RuleEditor({ rule, readOnly, onSaved, onCancel }: { rule: Rule | null; readOnly: boolean; onSaved: (r: Rule) => void; onCancel: () => void }) {
  const [form, setForm] = useState<RuleInput>(() => (rule ? { ...rule } : structuredClone(BLANK_RULE)));
  const [jsonMode, setJsonMode] = useState(() => isNested(form.definition.conditions) || (form.definition.steps ?? []).some((s) => isNested(s.conditions)));
  const [jsonText, setJsonText] = useState(() => JSON.stringify(form.definition, null, 2));
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [lookback, setLookback] = useState(24);
  const [ignoreCooldown, setIgnoreCooldown] = useState(false);

  const set = <K extends keyof RuleInput>(k: K, v: RuleInput[K]) => setForm((f) => ({ ...f, [k]: v }));
  const setDef = (patch: Partial<RuleInput["definition"]>) => setForm((f) => ({ ...f, definition: { ...f.definition, ...patch } }));

  const payload = (): RuleInput => {
    if (!jsonMode) return form;
    try {
      return { ...form, definition: JSON.parse(jsonText) };
    } catch (e) {
      throw new Error(`JSON của luật không hợp lệ: ${(e as Error).message}`);
    }
  };

  const save = useMutation({
    mutationFn: () => {
      const body = payload();
      return rule ? api.patch<Rule>(`/rules/${rule.id}`, body) : api.post<Rule>("/rules", body);
    },
    onSuccess: onSaved,
  });
  const test = useMutation({
    mutationFn: () => {
      const body = { lookback_hours: lookback, ignore_cooldown: ignoreCooldown };
      // Unsaved edits are tested as a draft so analysts can iterate before saving.
      const dirty = !rule || jsonMode || JSON.stringify(form) !== JSON.stringify(rule);
      return rule && !dirty
        ? api.post<DryRunResult>(`/rules/${rule.id}/test`, body)
        : api.post<DryRunResult>("/rules/draft/test", { ...body, draft: { ...payload(), name: payload().name || "draft" } });
    },
  });

  const switchType = (t: RuleType) => {
    setForm((f) => ({ ...f, rule_type: t, definition: structuredClone(DEFAULT_DEFINITIONS[t]) }));
    setJsonText(JSON.stringify(DEFAULT_DEFINITIONS[t], null, 2));
  };
  const toggleJson = () => {
    if (jsonMode) {
      try {
        const def = JSON.parse(jsonText);
        setForm((f) => ({ ...f, definition: def }));
        setJsonError(null);
        setJsonMode(false);
      } catch (e) {
        setJsonError((e as Error).message);
      }
    } else {
      setJsonText(JSON.stringify(form.definition, null, 2));
      setJsonMode(true);
    }
  };
  const steps = form.definition.steps ?? [];
  const setStep = (i: number, patch: Partial<SequenceStep>) => setDef({ steps: steps.map((s, j) => (j === i ? { ...s, ...patch } : s)) });

  return (
    <form
      className={styles.editor}
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <datalist id="rule-fields">{COMMON_FIELDS.map((f) => <option key={f} value={f} />)}</datalist>
      <fieldset disabled={readOnly} className={styles.fieldset}>
        <div className={styles.grid2}>
          <label className="field" style={{ gridColumn: "1 / -1" }}>
            <span>Tên luật</span>
            <input className="input" value={form.name} onChange={(e) => set("name", e.target.value)} required minLength={3} />
          </label>
          <label className="field" style={{ gridColumn: "1 / -1" }}>
            <span>Mô tả</span>
            <textarea className="input" rows={2} value={form.description} onChange={(e) => set("description", e.target.value)} />
          </label>
          <label className="field">
            <span>Loại luật</span>
            <select className="select" value={form.rule_type} onChange={(e) => switchType(e.target.value as RuleType)} disabled={!!rule}>
              <option value="threshold">Ngưỡng — đếm số lần ≥ N</option>
              <option value="sequence">Chuỗi — các bước theo đúng thứ tự</option>
              <option value="aggregation">Tổng hợp — số giá trị khác nhau ≥ N</option>
            </select>
          </label>
          <label className="field">
            <span>Mức độ</span>
            <select className="select" value={form.severity} onChange={(e) => set("severity", e.target.value as RuleInput["severity"])}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
            </select>
          </label>
          <label className="field">
            <span>Gom nhóm theo (cách nhau bởi dấu phẩy)</span>
            <CsvInput className="input mono" list="rule-fields" value={form.group_by} onChange={(v) => set("group_by", v)} required />
          </label>
          <div className={styles.grid2} style={{ gap: 8 }}>
            <label className="field">
              <span>Cửa sổ thời gian (giây)</span>
              <input className="input" type="number" min={1} value={form.window_seconds} onChange={(e) => set("window_seconds", Number(e.target.value))} />
            </label>
            <label className="field">
              <span>Chống lặp (giây)</span>
              <input className="input" type="number" min={0} value={form.cooldown_seconds} onChange={(e) => set("cooldown_seconds", Number(e.target.value))} />
            </label>
          </div>
          <label className="field">
            <span>MITRE tactic</span>
            <CsvInput className="input" placeholder="Credential Access, Discovery" value={form.mitre_tactics} onChange={(v) => set("mitre_tactics", v)} />
          </label>
          <label className="field">
            <span>MITRE technique</span>
            <CsvInput className="input mono" placeholder="T1110.001, T1046" value={form.mitre_techniques} onChange={(v) => set("mitre_techniques", v)} />
          </label>
        </div>

        <div className={styles.defHead}>
          <h3>Logic phát hiện</h3>
          <button type="button" className="btn btn-ghost btn-sm" onClick={toggleJson}>{jsonMode ? "Giao diện trực quan" : "{ } Sửa JSON"}</button>
        </div>
        {jsonMode ? (
          <>
            <textarea className="input mono" rows={14} value={jsonText} onChange={(e) => setJsonText(e.target.value)} spellCheck={false} />
            <span className="hint">Hỗ trợ nhóm điều kiện lồng nhau {"{ any: [...] }"} (một trong các điều kiện) / {"{ all: [...] }"} (tất cả).</span>
            {jsonError && <span className="error-text">{jsonError}</span>}
          </>
        ) : form.rule_type === "sequence" ? (
          <div className={styles.steps}>
            {steps.map((s, i) => (
              <div key={i} className={styles.step}>
                <div className="row">
                  <span className={styles.stepNo}>{i + 1}</span>
                  <input className="input" value={s.name} onChange={(e) => setStep(i, { name: e.target.value })} style={{ flex: 1 }} aria-label="Tên bước" />
                  <label className="row faint" style={{ fontSize: 12, gap: 6 }}>
                    tối thiểu
                    <input className="input" type="number" min={1} value={s.min_count ?? 1} onChange={(e) => setStep(i, { min_count: Number(e.target.value) })} style={{ width: 70 }} />
                  </label>
                  <button type="button" className="btn btn-ghost btn-sm" disabled={steps.length <= 2} onClick={() => setDef({ steps: steps.filter((_, j) => j !== i) })} aria-label="Xóa bước">✕</button>
                </div>
                <ConditionList value={s.conditions} onChange={(c) => setStep(i, { conditions: c })} />
              </div>
            ))}
            <button type="button" className="btn btn-sm" style={{ alignSelf: "flex-start" }} disabled={steps.length >= 10}
              onClick={() => setDef({ steps: [...steps, { name: `step_${steps.length + 1}`, conditions: [{ field: "event_type", op: "eq", value: "" }], min_count: 1 }] })}>
              + thêm bước
            </button>
          </div>
        ) : (
          <>
            <span className="hint">Sự kiện phải thỏa TẤT CẢ điều kiện sau:</span>
            <ConditionList value={form.definition.conditions ?? []} onChange={(c) => setDef({ conditions: c })} />
            {form.rule_type === "threshold" ? (
              <label className="field" style={{ maxWidth: 220 }}>
                <span>Cảnh báo khi số lần ≥</span>
                <input className="input" type="number" min={1} value={form.definition.count ?? 1} onChange={(e) => setDef({ count: Number(e.target.value) })} />
              </label>
            ) : (
              <div className={styles.grid2}>
                <label className="field">
                  <span>Đếm số giá trị khác nhau của trường</span>
                  <input className="input mono" list="rule-fields" value={form.definition.target_field ?? ""} onChange={(e) => setDef({ target_field: e.target.value })} />
                </label>
                <label className="field">
                  <span>Cảnh báo khi số giá trị khác nhau ≥</span>
                  <input className="input" type="number" min={1} value={form.definition.threshold ?? 1} onChange={(e) => setDef({ threshold: Number(e.target.value) })} />
                </label>
              </div>
            )}
          </>
        )}
      </fieldset>

      {save.error && <div className="error-text">{errorMessage(save.error)}</div>}

      <div className={`panel ${styles.testBox}`}>
        <div className="row">
          <strong>Chạy thử luật</strong>
          <span className="faint" style={{ fontSize: 12 }}>chạy lại trên log đã lưu — không tạo cảnh báo thật</span>
          <span className="spacer" />
          <label className="row faint" style={{ fontSize: 12, gap: 6 }}>
            xét log trong
            <select className="select" value={lookback} onChange={(e) => setLookback(Number(e.target.value))}>
              {[1, 6, 24, 72, 168, 720].map((h) => <option key={h} value={h}>{h < 24 ? `${h} giờ` : `${h / 24} ngày`}</option>)}
            </select>
          </label>
          <label className="row faint" style={{ fontSize: 12, gap: 6 }}>
            <input type="checkbox" checked={ignoreCooldown} onChange={(e) => setIgnoreCooldown(e.target.checked)} /> bỏ qua chống lặp
          </label>
          <button type="button" className="btn btn-sm" disabled={test.isPending} onClick={() => test.mutate()}>{test.isPending ? "Đang chạy…" : "▶ Chạy thử"}</button>
        </div>
        {test.error && <div className="error-text">{errorMessage(test.error)}</div>}
        {test.data && (
          <div style={{ marginTop: 10 }}>
            <div className={styles.testStats}>
              <div><b>{fmtNumber(test.data.events_scanned)}</b><span>sự kiện đã quét</span></div>
              <div><b>{fmtNumber(test.data.events_matching_filters)}</b><span>khớp điều kiện</span></div>
              <div><b style={{ color: test.data.would_fire ? "var(--sev-high)" : undefined }}>{fmtNumber(test.data.would_fire)}</b><span>sẽ sinh cảnh báo</span></div>
              <div><b>{fmtNumber(test.data.suppressed_by_cooldown)}</b><span>bị chặn do chống lặp</span></div>
            </div>
            {test.data.alerts.length > 0 && (
              <table className="table" style={{ marginTop: 8 }}>
                <thead><tr><th>Đối tượng</th><th>Sự kiện</th><th>Bắt đầu</th><th>Tóm tắt</th></tr></thead>
                <tbody>
                  {test.data.alerts.slice(0, 20).map((a, i) => (
                    <tr key={i}>
                      <td className="mono" style={{ fontSize: 12 }}>{a.group_value}</td>
                      <td>{a.event_count}</td>
                      <td className="faint" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{fmtTime(a.first_event_at)}</td>
                      <td className="faint" style={{ fontSize: 12 }}>{a.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>

      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button type="button" className="btn btn-ghost" onClick={onCancel}>Hủy</button>
        {!readOnly && <button type="submit" className="btn btn-primary" disabled={save.isPending}>{save.isPending ? "Đang lưu…" : rule ? "Lưu thay đổi" : "Tạo luật"}</button>}
      </div>
    </form>
  );
}
