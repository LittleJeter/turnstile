import type {
  AlertItem,
  BlastRadius,
  DashboardSummary,
  DetectionRuleItem,
  IdentityListItem,
  IncidentDetail,
  IncidentSummary,
  IngestResult,
  PlaybookCatalogItem,
  PlaybookExecution,
  ScenarioItem,
} from '../types/itdr';

const API_BASE = '/api/v1';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${API_BASE}${path}`, {
    headers: {
      ...(init?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...init?.headers,
    },
    ...init,
  });
  if (!resp.ok) {
    let message = `Request failed (${resp.status})`;
    try {
      const err = await resp.json();
      if (err?.detail) message = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail);
    } catch {
      // keep default message
    }
    throw new Error(message);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  getDashboard: () => request<DashboardSummary>('/dashboard/summary'),

  getIncidents: (params?: { severity?: string; status?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.severity) sp.set('severity', params.severity);
    if (params?.status) sp.set('status', params.status);
    if (params?.q) sp.set('q', params.q);
    const qs = sp.toString();
    return request<IncidentSummary[]>(`/incidents${qs ? `?${qs}` : ''}`);
  },

  getIncidentDetail: (id: number) => request<IncidentDetail>(`/incidents/${id}`),

  updateIncident: (id: number, body: { status?: string; note?: string; author?: string }) =>
    request<IncidentSummary>(`/incidents/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),

  exportIncidentMarkdown: async (id: number): Promise<string> => {
    const resp = await fetch(`${API_BASE}/incidents/${id}/export?format=markdown`);
    if (!resp.ok) throw new Error(`Export failed (${resp.status})`);
    return resp.text();
  },

  getAlerts: (params?: { severity?: string; source?: string; actor?: string }) => {
    const sp = new URLSearchParams();
    if (params?.severity) sp.set('severity', params.severity);
    if (params?.source) sp.set('source', params.source);
    if (params?.actor) sp.set('actor', params.actor);
    const qs = sp.toString();
    return request<AlertItem[]>(`/alerts${qs ? `?${qs}` : ''}`);
  },

  getRules: () => request<DetectionRuleItem[]>('/rules'),

  toggleRule: (ruleId: string, enabled: boolean) =>
    request<{ rule_id: string; enabled: boolean }>(`/rules/${ruleId}/toggle`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),

  testRule: (ruleId: string, events: Record<string, unknown>[]) =>
    request<{
      rule_id: string;
      events_tested: number;
      triggered: boolean;
      match_count: number;
      matches: Array<{
        actor_id: string;
        summary: string;
        matched_event_ids: string[];
        evidence: Record<string, unknown>;
        event_time: string;
      }>;
    }>(`/rules/${ruleId}/test`, {
      method: 'POST',
      body: JSON.stringify({ events }),
    }),

  getIdentities: () => request<IdentityListItem[]>('/identities'),

  getBlastRadius: (identityId: string) =>
    request<BlastRadius>(`/identities/${encodeURIComponent(identityId)}/blast-radius`),

  getPlaybookCatalog: () => request<PlaybookCatalogItem[]>('/playbooks/catalog'),

  executePlaybook: (body: {
    incident_id?: number | null;
    alert_id?: number | null;
    actor_id: string;
    action_type: string;
    executed_by?: string;
  }) =>
    request<PlaybookExecution>('/playbooks/execute', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getScenarios: () => request<ScenarioItem[]>('/ingest/scenarios'),

  replayScenario: (scenarioId: string) =>
    request<IngestResult>(`/ingest/scenario/${scenarioId}`, { method: 'POST' }),

  uploadLogFile: (file: File) => {
    const form = new FormData();
    form.append('file', file);
    return request<IngestResult>('/ingest/upload', { method: 'POST', body: form });
  },

  ingestRawJson: (payload: unknown) =>
    request<IngestResult>('/ingest/json', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  resetDemo: (reseed = true) =>
    request<{ reset: boolean; reseeded: boolean }>(`/ingest/reset?reseed=${reseed}`, {
      method: 'POST',
    }),
};
