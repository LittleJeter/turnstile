export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved_tp' | 'resolved_fp';

export interface NormalizedEvent {
  id: number;
  event_uid: string;
  source_type: 'aws_cloudtrail' | 'okta';
  ocsf_class_uid: number;
  ocsf_class_name: string;
  activity_name: string;
  event_time: string;
  actor_id: string;
  actor_email: string | null;
  actor_type: string;
  target_resource: string | null;
  src_ip: string | null;
  geo_country: string | null;
  geo_city: string | null;
  geo_lat: number | null;
  geo_lon: number | null;
  user_agent: string | null;
  status: string;
  error_code: string | null;
  scenario_tag: string | null;
  raw_event: Record<string, unknown>;
}

export interface AlertActionLog {
  execution_id: number;
  action_type: string;
  action_label: string;
  is_restore?: boolean;
  summary: string;
  executed_by: string;
  executed_at: string;
}

export interface AlertItem {
  id: number;
  rule_id: string;
  rule_name: string;
  severity: Severity;
  source_types: string[];
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique_name: string;
  actor_id: string;
  summary: string;
  matched_event_ids: string[];
  evidence: Record<string, unknown>;
  recommended_actions: string[];
  actions_taken: AlertActionLog[];
  blast_radius_score: number | null;
  blast_radius_tier: Severity;
  blast_radius_details: Record<string, unknown>;
  event_time: string;
  created_at: string;
  incident_id: number | null;
}

export interface GraphNode {
  id: string;
  display_name: string;
  node_type: 'user' | 'group' | 'aws_role' | 'aws_policy' | 'resource';
  provider: 'okta' | 'aws';
  privilege_level: string;
  criticality: number;
  is_quarantined: boolean;
}

export interface GraphEdge {
  id: number;
  source: string;
  target: string;
  relation: string;
  description: string;
}

export interface CrownJewel {
  id: string;
  display_name: string;
  provider: string;
  criticality: number;
  arn: string | null;
}

export interface IdentityNode {
  id: string;
  node_type: string;
  provider: string;
  display_name: string;
  email: string | null;
  arn: string | null;
  privilege_level: string;
  criticality: number;
  mfa_enabled: boolean;
  is_suspended: boolean;
  quarantine_policy_attached: boolean;
  sessions_revoked_at: string | null;
  active_access_keys: Array<{ access_key_id: string; status: string; created: string }>;
  aliases?: string[];
  meta: Record<string, string>;
}

export interface IdentityListItem extends IdentityNode {
  blast_radius_score: number | null;
  blast_radius_tier: Severity;
  reachable_crown_jewels: CrownJewel[];
  alert_count: number;
}

export interface BlastRadius {
  actor_id: string;
  resolved_node_id: string | null;
  is_known_identity: boolean;
  score: number | null;
  tier: Severity;
  reachable_crown_jewels: CrownJewel[];
  paths: Array<Array<{ id: string; display_name: string; node_type: string; provider: string }>>;
  graph_nodes: GraphNode[];
  graph_edges: GraphEdge[];
  identity: IdentityNode | null;
}

export interface PlaybookExecution {
  id: number;
  incident_id: number | null;
  actor_id: string;
  action_type: string;
  action_label: string;
  status: string;
  parameters: Record<string, unknown>;
  summary: string;
  generated_artifacts: {
    mode?: string;
    timestamp?: string;
    cli_commands?: string[];
    iam_policy_json?: Record<string, unknown>;
    disabled_keys?: string[];
  };
  executed_by: string;
  executed_at: string;
}

export interface IncidentNote {
  author: string;
  text: string;
  created_at: string;
}

export interface IncidentSummary {
  id: number;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  actor_id: string;
  actor_display: string;
  mitre_tactics: string[];
  mitre_techniques: string[];
  max_blast_radius: number | null;
  alert_count: number;
  summary: string;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends IncidentSummary {
  notes: IncidentNote[];
  alerts: AlertItem[];
  timeline_events: NormalizedEvent[];
  blast_radius: BlastRadius;
  playbooks: PlaybookExecution[];
}

export interface DetectionRuleItem {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  enabled: boolean;
  log_sources: string[];
  rule_type: string;
  window_minutes: number;
  mitre_attack: {
    tactic: string;
    technique_id: string;
    technique_name: string;
  };
  false_positives: string[];
  triage_runbook: string[];
  recommended_actions: string[];
  source_file: string;
  raw_yaml: string;
  transpiled_queries: {
    sigma: string;
    sql: string;
    spl: string;
  };
  alert_hits: number;
}

export interface DashboardSummary {
  kpis: {
    total_events: number;
    total_alerts: number;
    critical_alerts: number;
    open_incidents: number;
    contained_incidents: number;
    total_incidents: number;
    active_rules: number;
    total_rules: number;
    high_risk_identities: number;
    unmapped_alerts: number;
    playbooks_executed: number;
  };
  alert_severity_breakdown: Record<string, number>;
  incident_severity_breakdown: Record<string, number>;
  source_breakdown: Record<string, number>;
  ocsf_class_breakdown: Record<string, number>;
  mitre_coverage: Array<{
    tactic: string;
    techniques: Array<{
      rule_id: string;
      rule_name: string;
      technique_id: string;
      technique_name: string;
      severity: Severity;
      enabled: boolean;
      alert_hits: number;
      log_sources: string[];
    }>;
  }>;
  top_identities: Array<{
    id: string;
    display_name: string;
    email: string | null;
    provider: string;
    privilege_level: string;
    blast_radius_score: number | null;
    blast_radius_tier: Severity;
    crown_jewel_count: number;
    alert_count: number;
    is_quarantined: boolean;
  }>;
  blind_spots: Array<{ area: string; detail: string }>;
  invariants: Array<{ name: string; detail: string }>;
}

export interface ScenarioItem {
  id: string;
  name: string;
  description: string;
  expected_rules: string[];
  event_count: number;
}

export interface PlaybookCatalogItem {
  action_type: string;
  label: string;
  description: string;
  provider: string;
}

export interface IngestResult {
  events_ingested: number;
  events_skipped_duplicate: number;
  alerts_created: number;
  incidents_affected: number[];
  source_breakdown: Record<string, number>;
}
