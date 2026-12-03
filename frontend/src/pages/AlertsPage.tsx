import { useState } from 'react';
import { CheckCircle2, ChevronRight } from 'lucide-react';
import type { AlertItem } from '../types/itdr';
import { SeverityBadge, SourceBadge } from '../components/SeverityBadge';

interface AlertsPageProps {
  alerts: AlertItem[];
  onSelectIncident: (id: number) => void;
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

export function AlertsPage({ alerts, onSelectIncident }: AlertsPageProps) {
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('');

  const filtered = alerts.filter((a) => {
    if (severity && a.severity !== severity) return false;
    if (source && !a.source_types.includes(source)) return false;
    return true;
  });

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Detections</h1>
          <p className="page-subtitle">
            Individual rule matches enriched with MITRE ATT&amp;CK context and exposure scores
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
            {filtered.map((a) => (
              <button
                key={a.id}
                type="button"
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
                      marginBottom: 6,
                    }}
                  >
                    {a.summary}
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    <span className="tag-subtle mono">{a.rule_id}</span>
                    <span className="tag-subtle mono">
                      {a.mitre_technique_id} · {a.mitre_tactic}
                    </span>
                    {a.source_types.map((s) => (
                      <SourceBadge key={s} source={s} />
                    ))}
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
                          <CheckCircle2 size={13} color="var(--ok)" style={{ flexShrink: 0 }} />
                          <span>
                            <strong>{act.action_label}</strong>{' '}
                            <span style={{ color: 'var(--text-secondary)' }}>— {act.summary}</span>
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexShrink: 0 }}>
                  <div style={{ textAlign: 'end' }}>
                    <div className="tabular" style={{ fontSize: '0.86rem', fontWeight: 600 }}>
                      {a.blast_radius_score}/100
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
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
