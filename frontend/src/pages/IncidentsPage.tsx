import { useState } from 'react';
import { ChevronRight, Search } from 'lucide-react';
import type { IncidentSummary } from '../types/itdr';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';

interface IncidentsPageProps {
  incidents: IncidentSummary[];
  onSelectIncident: (id: number) => void;
}

const STATUS_SEGMENTS = [
  { value: '', label: 'All' },
  { value: 'open', label: 'Open' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'contained', label: 'Contained' },
  { value: 'resolved_tp', label: 'Resolved' },
];

export function IncidentsPage({ incidents, onSelectIncident }: IncidentsPageProps) {
  const [status, setStatus] = useState('');
  const [query, setQuery] = useState('');

  const filtered = incidents.filter((inc) => {
    if (status && inc.status !== status) return false;
    if (query) {
      const q = query.toLowerCase();
      const hay =
        `${inc.title} ${inc.actor_id} ${inc.actor_display} ${inc.mitre_tactics.join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Incidents</h1>
          <p className="page-subtitle">
            Correlated multi-stage identity threats across Okta and AWS
          </p>
        </div>
      </div>

      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Filter by incident status">
          {STATUS_SEGMENTS.map((seg) => (
            <button
              key={seg.value}
              type="button"
              className="segment-btn"
              aria-pressed={status === seg.value}
              onClick={() => setStatus(seg.value)}
            >
              {seg.label}
            </button>
          ))}
        </div>

        <div style={{ position: 'relative', width: 280, maxWidth: '100%' }}>
          <Search
            size={15}
            style={{
              position: 'absolute',
              insetInlineStart: 12,
              insetBlockStart: '50%',
              transform: 'translateY(-50%)',
              color: 'var(--text-tertiary)',
            }}
          />
          <input
            type="search"
            className="input"
            placeholder="Search actor or tactic"
            aria-label="Search incidents"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            style={{ width: '100%', paddingInlineStart: 34, borderRadius: 980 }}
          />
        </div>
      </div>

      <div className="card-flush">
        {filtered.length === 0 ? (
          <div
            style={{
              textAlign: 'center',
              padding: 44,
              color: 'var(--text-secondary)',
              fontSize: '0.9rem',
            }}
          >
            No incidents match the selected filter.
          </div>
        ) : (
          <div className="inset-list">
            {filtered.map((inc) => (
              <button
                key={inc.id}
                type="button"
                className="list-row interactive"
                onClick={() => onSelectIncident(inc.id)}
              >
                <div style={{ minWidth: 0 }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      marginBottom: 5,
                      flexWrap: 'wrap',
                    }}
                  >
                    <SeverityBadge severity={inc.severity} />
                    <StatusBadge status={inc.status} />
                    <span style={{ fontSize: '0.78rem', color: 'var(--text-tertiary)' }}>
                      #{inc.id} · {inc.alert_count} {inc.alert_count === 1 ? 'detection' : 'detections'}
                    </span>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: '0.95rem', marginBottom: 3 }}>
                    {inc.title}
                  </div>
                  <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                    {inc.mitre_tactics.join('  ›  ')}
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 18, flexShrink: 0 }}>
                  <div style={{ textAlign: 'end' }}>
                    <div className="tabular" style={{ fontWeight: 600, fontSize: '0.9rem' }}>
                      {inc.max_blast_radius !== null ? (
                        <>
                          {inc.max_blast_radius}
                          <span style={{ color: 'var(--text-tertiary)', fontWeight: 400 }}>/100</span>
                        </>
                      ) : (
                        <span style={{ color: 'var(--text-secondary)', fontWeight: 500 }}>Unknown</span>
                      )}
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--text-tertiary)' }}>
                      {new Date(inc.last_seen).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </div>
                  </div>
                  <ChevronRight size={18} color="var(--text-tertiary)" />
                </div>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
