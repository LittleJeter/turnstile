import { useEffect, useState } from 'react';
import { ChevronRight } from 'lucide-react';
import { api } from '../api/client';
import type { BlastRadius, IdentityListItem } from '../types/itdr';
import { BlastRadiusGraph } from '../components/BlastRadiusGraph';
import { SourceBadge } from '../components/SeverityBadge';

interface IdentitiesPageProps {
  identities: IdentityListItem[];
  focusedIdentityKey?: string | null;
}

export function IdentitiesPage({ identities, focusedIdentityKey }: IdentitiesPageProps) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [blast, setBlast] = useState<BlastRadius | null>(null);

  useEffect(() => {
    if (focusedIdentityKey) {
      setSelectedId(focusedIdentityKey);
      return;
    }
    if (!selectedId && identities.length > 0) {
      setSelectedId(identities[0].email ?? identities[0].id);
    }
  }, [identities, focusedIdentityKey, selectedId]);

  useEffect(() => {
    if (!selectedId) return;
    api
      .getBlastRadius(selectedId)
      .then(setBlast)
      .catch(() => setBlast(null));
  }, [selectedId]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Identities</h1>
          <p className="page-subtitle">
            Federated Okta users, AWS IAM principals, and crown-jewel permission paths
          </p>
        </div>
      </div>

      <div className="grid-incident">
        <div className="card-flush">
          <div className="inset-list">
            {identities.map((id) => {
              const key = id.email ?? id.id;
              const isSelected = selectedId === key;
              const activeKeys = id.active_access_keys.filter((k) => k.status === 'Active').length;
              const quarantined = id.is_suspended || id.quarantine_policy_attached;

              return (
                <button
                  key={id.id}
                  type="button"
                  className={`list-row interactive ${isSelected ? 'selected' : ''}`}
                  onClick={() => setSelectedId(key)}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 3 }}>
                      <span style={{ fontWeight: 600, fontSize: '0.92rem' }}>{id.display_name}</span>
                      <SourceBadge source={id.provider} />
                      {quarantined && (
                        <span className="status-pill">
                          <span className="status-dot dot-ok" /> Quarantined
                        </span>
                      )}
                    </div>
                    <div
                      style={{
                        fontSize: '0.78rem',
                        color: 'var(--text-secondary)',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {id.email ?? id.arn ?? id.id}
                    </div>
                    <div
                      style={{
                        fontSize: '0.75rem',
                        color: 'var(--text-tertiary)',
                        marginTop: 3,
                      }}
                    >
                      {id.mfa_enabled ? 'MFA Enabled' : 'MFA Disabled'} · {activeKeys} active key(s)
                    </div>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexShrink: 0 }}>
                    <div style={{ textAlign: 'end' }}>
                      <div className="tabular" style={{ fontWeight: 600, fontSize: '0.9rem' }}>
                        {id.blast_radius_score ?? 'Unknown'}
                      </div>
                      <div style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)' }}>
                        Exposure
                      </div>
                    </div>
                    <ChevronRight size={17} color="var(--text-tertiary)" />
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="card" style={{ position: 'sticky', insetBlockStart: 24 }}>
          <h2 className="section-title">Permission Graph</h2>
          {blast ? (
            <BlastRadiusGraph blast={blast} />
          ) : (
            <div style={{ color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
              Select an identity to inspect its cloud reachability graph.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
