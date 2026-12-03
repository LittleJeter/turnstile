import { useState } from 'react';
import { CheckCircle2, ChevronRight, RotateCcw } from 'lucide-react';
import { api } from '../api/client';
import type { AlertItem } from '../types/itdr';
import { SeverityBadge, SourceBadge } from '../components/SeverityBadge';

interface AlertsPageProps {
  alerts: AlertItem[];
  onSelectIncident: (id: number) => void;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

const SEV_SEGMENTS = [
  { value: '', label: 'All' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
];

const SRC_SEGMENTS = [
  { value: '', label: 'All Sources' },
  { value: 'aws_cloudtrail', label: 'CloudTrail' },
  { value: 'okta', label: 'Okta' },
];

const ACTION_SHORT_LABELS: Record<string, string> = {
  revoke_okta_sessions: 'Clear Okta Sessions',
  attach_iam_deny_all: 'Quarantine IAM',
  disable_iam_access_keys: 'Disable Keys',
  revoke_role_sessions: 'Revoke STS Sessions',
};

export function AlertsPage({ alerts, onSelectIncident, onRefresh, onNotify }: AlertsPageProps) {
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('');
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const filtered = alerts.filter((a) => {
    if (severity && a.severity !== severity) return false;
    if (source && !a.source_types.includes(source)) return false;
    return true;
  });

  const handleQuickAction = async (
    e: React.MouseEvent,
    alert: AlertItem,
    actionType: string,
  ) => {
    e.stopPropagation();
    const key = `${alert.id}-${actionType}`;
    setBusyKey(key);
    try {
      const exec = await api.executePlaybook({
        incident_id: alert.incident_id,
        alert_id: alert.id,
        actor_id: alert.actor_id,
        action_type: actionType,
      });
      onNotify(`Logged on ${alert.rule_id}: ${exec.action_label}`);
      onRefresh();
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Detections</h1>
          <p className="page-subtitle">
            Individual rule matches with direct containment controls and action audit logs
          </p>
        </div>
      </div>

      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Filter alerts by severity">
          {SEV_SEGMENTS.map((s) => (
            <button
              key={s.value}
              type="button"
              className="segment-btn"
              aria-pressed={severity === s.value}
              onClick={() => setSeverity(s.value)}
            >
              {s.label}
            </button>
          ))}
        </div>

        <div className="segmented" role="group" aria-label="Filter alerts by source">
          {SRC_SEGMENTS.map((s) => (
            <button
              key={s.value}
              type="button"
              className="segment-btn"
              aria-pressed={source === s.value}
              onClick={() => setSource(s.value)}
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      <div className="card-flush">
        {filtered.length === 0 ? (
          <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-secondary)' }}>
            No detections match the current filter.
          </div>
        ) : (
          <div className="inset-list">
            {filtered.map((a) => {
              const hasContainment = a.actions_taken?.some((x) => !x.is_restore);
              return (
                <div
                  key={a.id}
                  className={`list-row ${a.incident_id ? 'interactive' : ''}`}
                  onClick={() => a.incident_id && onSelectIncident(a.incident_id)}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        marginBottom: 4,
                        flexWrap: 'wrap',
                      }}
                    >
                      <SeverityBadge severity={a.severity} />
                      <span style={{ fontWeight: 600, fontSize: '0.92rem' }}>{a.rule_name}</span>
                      {a.actions_taken?.length > 0 && (
                        <span className="status-pill">
                          <span className="status-dot dot-ok" />
                          {a.actions_taken.length}{' '}
                          {a.actions_taken.length === 1 ? 'action logged' : 'actions logged'}
                        </span>
                      )}
                    </div>
                    <div
                      style={{
                        fontSize: '0.82rem',
                        color: 'var(--text-secondary)',
                        marginBottom: 8,
                      }}
                    >
                      {a.summary}
                    </div>

                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        flexWrap: 'wrap',
                      }}
                    >
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <span className="tag-subtle mono">{a.rule_id}</span>
                        <span className="tag-subtle mono">
                          {a.mitre_technique_id} · {a.mitre_tactic}
                        </span>
                        {a.source_types.map((s) => (
                          <SourceBadge key={s} source={s} />
                        ))}
                      </div>

                      {/* Direct Per-Alert Containment & Restore Controls */}
                      <div
                        style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        {a.recommended_actions.map((act) => {
                          const key = `${a.id}-${act}`;
                          return (
                            <button
                              key={act}
                              type="button"
                              className="btn btn-tinted-danger btn-sm"
                              disabled={busyKey !== null}
                              onClick={(e) => void handleQuickAction(e, a, act)}
                            >
                              {busyKey === key
                                ? 'Running…'
                                : (ACTION_SHORT_LABELS[act] ?? act)}
                            </button>
                          );
                        })}
                        {hasContainment && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyKey !== null}
                            onClick={(e) =>
                              void handleQuickAction(e, a, 'restore_identity_access')
                            }
                          >
                            <RotateCcw size={12} /> Lift Quarantine
                          </button>
                        )}
                      </div>
                    </div>

                    {a.actions_taken?.length > 0 && (
                      <div
                        style={{
                          marginTop: 10,
                          padding: '8px 12px',
                          borderRadius: 10,
                          background: 'var(--bg-window)',
                          border: '1px solid var(--border-hairline)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 5,
                        }}
                      >
                        {a.actions_taken.map((act, idx) => (
                          <div
                            key={`${act.execution_id}-${idx}`}
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              gap: 7,
                              fontSize: '0.78rem',
                            }}
                          >
                            {act.is_restore ? (
                              <RotateCcw size={13} color="var(--accent)" style={{ flexShrink: 0 }} />
                            ) : (
                              <CheckCircle2 size={13} color="var(--ok)" style={{ flexShrink: 0 }} />
                            )}
                            <span>
                              <strong>{act.action_label}</strong>{' '}
                              <span style={{ color: 'var(--text-secondary)' }}>
                                — {act.summary}
                              </span>
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexShrink: 0 }}>
                    <div style={{ textAlign: 'end' }}>
                      <div className="tabular" style={{ fontSize: '0.86rem', fontWeight: 600 }}>
                        {a.blast_radius_score !== null ? `${a.blast_radius_score}/100` : 'Unknown'}
                      </div>
                      <div style={{ fontSize: '0.74rem', color: 'var(--text-tertiary)' }}>
                        {new Date(a.event_time).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </div>
                    </div>
                    {a.incident_id && <ChevronRight size={17} color="var(--text-tertiary)" />}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
