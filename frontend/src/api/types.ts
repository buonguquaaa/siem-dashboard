export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type AlertStatus = "new" | "acknowledged" | "investigating" | "resolved" | "false_positive";
export type RuleType = "threshold" | "sequence" | "aggregation";
export type SourceType = "firewall" | "ids" | "auth" | "endpoint" | "dns" | "proxy" | "generic";

export interface User {
  id: string;
  email: string;
  username: string;
  role: "admin" | "analyst";
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface LogEvent {
  id: string;
  timestamp: string;
  ingested_at: string;
  source_type: SourceType;
  source_ip: string | null;
  dest_ip: string | null;
  source_port: number | null;
  dest_port: number | null;
  protocol: string | null;
  hostname: string | null;
  username: string | null;
  event_type: string;
  action: string | null;
  severity: Severity;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  raw_message: string | null;
  normalized: Record<string, unknown>;
  tags: string[];
  ingest_source: string;
  raw?: unknown;
}

export interface Note {
  author: string;
  text: string;
  created_at: string;
}

export interface StatusChange {
  from: AlertStatus | null;
  to: AlertStatus;
  actor: string;
  at: string;
}

export interface Alert {
  id: string;
  rule_id: string;
  rule_name: string;
  rule_type: RuleType;
  severity: Severity;
  status: AlertStatus;
  mitre_tactics: string[];
  mitre_techniques: string[];
  group_by: string[];
  group_value: string;
  matched_event_ids: string[];
  event_count: number;
  summary: string;
  first_event_at: string | null;
  last_event_at: string | null;
  assignee: string | null;
  analyst_notes: Note[];
  status_history: StatusChange[];
  created_at: string;
  updated_at: string;
  allowed_transitions?: AlertStatus[];
}

export interface Condition {
  field?: string;
  op?: string;
  value?: unknown;
  any?: Condition[];
  all?: Condition[];
}

export interface SequenceStep {
  name: string;
  conditions: Condition[];
  min_count?: number;
}

export interface RuleDefinition {
  conditions?: Condition[];
  count?: number;
  target_field?: string;
  threshold?: number;
  steps?: SequenceStep[];
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  rule_type: RuleType;
  severity: Severity;
  enabled: boolean;
  group_by: string[];
  window_seconds: number;
  cooldown_seconds: number;
  mitre_tactics: string[];
  mitre_techniques: string[];
  definition: RuleDefinition;
  is_builtin: boolean;
  trigger_count: number;
  last_triggered_at: string | null;
  updated_at: string;
}

export type RuleInput = Omit<Rule, "id" | "is_builtin" | "trigger_count" | "last_triggered_at" | "updated_at">;

export interface DryRunResult {
  events_scanned: number;
  events_matching_filters: number;
  would_fire: number;
  suppressed_by_cooldown: number;
  lookback_hours: number;
  alerts: {
    group_value: string;
    event_count: number;
    summary: string;
    first_event_at: string;
    last_event_at: string;
  }[];
}

export interface DashboardSummary {
  range: string;
  kpis: {
    total_events: number;
    events_in_range: number;
    open_alerts: number;
    critical_high_open: number;
    active_rules: number;
    total_rules: number;
    alerts_in_range: number;
    mtta_seconds: number | null;
  };
  timeline: ({ t: string; total: number } & Record<Severity, number>)[];
  severity_breakdown: { events: { severity: Severity; count: number }[]; alerts: { severity: Severity; count: number }[] };
  alert_status: { status: AlertStatus; count: number }[];
  top_sources: { source_ip: string; events: number; last_seen: string | null; event_types: string[] }[];
  mitre_tactics: { tactic: string; alerts: number; techniques: string[] }[];
  top_rules: { rule_name: string; alerts: number }[];
  events_by_source_type: Record<string, number>;
  recent_alerts: Alert[];
}

export interface Scenario {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  tags: string[];
  mitre: { tactic: string; technique: string; name: string }[];
  variables: Record<string, unknown>;
  expected_rules: string[];
  total_events: number;
  estimated_seconds: number;
  steps_summary: { name: string; source_type: SourceType; repeat: number; delay_seconds: number; technique?: string }[];
}

export interface ScenarioRun {
  id: string;
  scenario_id: string;
  scenario_name: string;
  status: "pending" | "running" | "completed" | "failed" | "cancelled";
  total_events: number;
  events_sent: number;
  progress: number;
  current_step: string | null;
  variables: Record<string, unknown>;
  error: string | null;
  started_by: string;
  started_at: string;
  finished_at: string | null;
  alerts?: { id: string; rule_name: string; severity: Severity; group_value: string; created_at: string; mitre_techniques: string[] }[];
}

export interface PipelineStatus {
  log_stream: { length: number; pending?: number; lag?: number | null };
  alert_stream: { length: number };
  dlq: { length: number };
  worker_online: boolean;
  worker: { processed_total: number; alerts_created: number; rules_loaded: number; suppressed: Record<string, number> } | null;
}

export interface ImportResult {
  filename: string;
  detected_format: string;
  accepted: number;
  rejected: number;
  errors: { index: number; error: string }[];
}
