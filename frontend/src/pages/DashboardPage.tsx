import { ChevronRight, CheckCircle2, MinusCircle } from 'lucide-react';
import type { DashboardSummary, IncidentSummary } from '../types/itdr';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';

interface DashboardPageProps {
  summary: DashboardSummary | null;
  incidents: IncidentSummary[];
  onSelectIncident: (id: number) => void;
  onNavigate: (tab: string) => void;
}

export function DashboardPage({
  summary,
  incidents,
  onSelectIncident,
  onNavigate,
}: DashboardPageProps) {
  if (!summary) {
    return (
      <div className="card" style={{ color: 'var(--text-secondary)' }}>
        Loading security posture…
      </div>
    );
  }

  const { kpis, alert_severity_breakdown, source_breakdown, ocsf_class_breakdown } = summary;
  const totalAlerts = Math.max(kpis.total_alerts, 1);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Overview</h1>
          <p className="page-subtitle">
            Identity threat posture across AWS CloudTrail and Okta
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button type="button" className="btn" onClick={() => onNavigate('ingest')}>
            Simulate Scenario
          </button>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('incidents')}>
            Review Incidents
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Open Incidents</div>
          <div
            className="kpi-value tabular"
            style={{ color: kpis.open_incidents > 0 ? 'var(--sev-critical)' : undefined }}
          >
            {kpis.open_incidents}
          </div>
          <div className="kpi-meta">
            {kpis.contained_incidents} contained · {kpis.total_incidents} total
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Critical Detections</div>
          <div className="kpi-value tabular">{kpis.critical_alerts}</div>
          <div className="kpi-meta">{kpis.total_alerts} total alerts correlated</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">High-Exposure Identities</div>
          <div className="kpi-value tabular">{kpis.high_risk_identities}</div>
          <div className="kpi-meta">
            {kpis.unmapped_alerts > 0
              ? `${kpis.unmapped_alerts} alert(s) from unmapped principals`
              : 'Exposure score 70 or above'}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Active Rules</div>
          <div className="kpi-value tabular">
            {kpis.active_rules}
            <span style={{ color: 'var(--text-tertiary)', fontWeight: 400 }}>
              /{kpis.total_rules}
            </span>
          </div>
          <div className="kpi-meta">{kpis.total_events} OCSF events analyzed</div>
        </div>
      </div>

      <div className="grid-2" style={{ marginBottom: 24 }}>
        {/* Priority Incidents */}
        <div>
          <h2 className="section-title">
            <span>Priority Incidents</span>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('incidents')}>
              See All
            </button>
          </h2>
          <div className="card-flush">
            {incidents.length === 0 ? (
              <div style={{ padding: 24, color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
                No active incidents. Run a scenario in Simulator to generate detections.
              </div>
            ) : (
              <div className="inset-list">
                {incidents.slice(0, 4).map((inc) => (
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
                          marginBottom: 4,
                          flexWrap: 'wrap',
                        }}
                      >
                        <SeverityBadge severity={inc.severity} />
                        <StatusBadge status={inc.status} />
                        <span style={{ fontSize: '0.76rem', color: 'var(--text-tertiary)' }}>
                          {inc.alert_count} {inc.alert_count === 1 ? 'alert' : 'alerts'}
                        </span>
                      </div>
                      <div
                        style={{
                          fontWeight: 600,
                          fontSize: '0.9rem',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {inc.actor_display}
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        {inc.mitre_tactics.join(' · ')}
                      </div>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexShrink: 0 }}>
                      <div style={{ textAlign: 'end' }}>
                        <div className="tabular" style={{ fontSize: '0.84rem', fontWeight: 600 }}>
                          {inc.max_blast_radius !== null ? inc.max_blast_radius : 'Unknown'}
                        </div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-tertiary)' }}>
                          Exposure
                        </div>
                      </div>
                      <ChevronRight size={17} color="var(--text-tertiary)" />
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Telemetry Summary */}
        <div>
          <h2 className="section-title">Telemetry Summary</h2>
          <div className="card">
            <div style={{ marginBottom: 20 }}>
              <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: 10 }}>
                Detections by Severity
              </div>
              {(['critical', 'high', 'medium', 'low'] as const).map((sev) => {
                const count = alert_severity_breakdown[sev] ?? 0;
                const pct = Math.round((count / totalAlerts) * 100);
                const color =
                  sev === 'critical'
                    ? 'var(--sev-critical)'
                    : sev === 'high'
                      ? 'var(--sev-high)'
                      : sev === 'medium'
                        ? 'var(--sev-medium)'
                        : 'var(--sev-low)';
                return (
                  <div key={sev} style={{ marginBottom: 10 }}>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        fontSize: '0.82rem',
                        marginBottom: 4,
                      }}
                    >
                      <span style={{ textTransform: 'capitalize', fontWeight: 500 }}>{sev}</span>
                      <span className="tabular" style={{ color: 'var(--text-secondary)' }}>
                        {count}
                      </span>
                    </div>
                    <div className="score-bar-track">
                      <div
                        className="score-bar-fill"
                        style={{ width: `${pct}%`, background: color }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '1fr 1fr',
                gap: 12,
                paddingTop: 14,
                borderTop: '1px solid var(--border-hairline)',
              }}
            >
              <div>
                <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)', marginBottom: 6 }}>
                  Sources
                </div>
                {Object.entries(source_breakdown).map(([src, cnt]) => (
                  <div
                    key={src}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: '0.83rem',
                      marginBottom: 4,
                    }}
                  >
                    <span>{src === 'aws_cloudtrail' ? 'AWS CloudTrail' : 'Okta'}</span>
                    <span className="tabular" style={{ fontWeight: 600 }}>
                      {cnt}
                    </span>
                  </div>
                ))}
              </div>

              <div>
                <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)', marginBottom: 6 }}>
                  OCSF Classes
                </div>
                {Object.entries(ocsf_class_breakdown).map(([cls, cnt]) => (
                  <div
                    key={cls}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: '0.83rem',
                      marginBottom: 4,
                    }}
                  >
                    <span>{cls}</span>
                    <span className="tabular" style={{ fontWeight: 600 }}>
                      {cnt}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* MITRE ATT&CK Coverage */}
      <div style={{ marginBottom: 24 }}>
        <h2 className="section-title">
          <span>MITRE ATT&amp;CK Cloud Coverage</span>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', fontWeight: 400 }}>
            {kpis.active_rules} of {kpis.total_rules} rules active across {summary.mitre_coverage.length} tactics
          </span>
        </h2>
        <div className="card">
          <div className="mitre-grid">
            {summary.mitre_coverage.map((col) => (
              <div key={col.tactic} className="mitre-col">
                <div className="mitre-col-header">{col.tactic}</div>
                {col.techniques.map((tech) => (
                  <div
                    key={tech.rule_id}
                    className={`mitre-cell ${tech.alert_hits > 0 ? 'detected' : ''}`}
                    style={{ opacity: tech.enabled ? 1 : 0.55 }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        marginBottom: 4,
                      }}
                    >
                      <span
                        className="mono"
                        style={{ fontSize: '0.73rem', color: 'var(--text-secondary)' }}
                      >
                        {tech.technique_id}
                      </span>
                      {!tech.enabled ? (
                        <MinusCircle size={14} color="var(--text-tertiary)" />
                      ) : tech.alert_hits > 0 ? (
                        <span className="status-pill tabular">
                          <span className="status-dot dot-critical" />
                          {tech.alert_hits}
                        </span>
                      ) : (
                        <CheckCircle2 size={14} color="var(--ok)" />
                      )}
                    </div>
                    <div style={{ fontWeight: 500, fontSize: '0.8rem', lineHeight: 1.35 }}>
                      {tech.rule_name}
                    </div>
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Honest Coverage Blind Spots & Architectural Invariants */}
      <div className="grid-2" style={{ marginBottom: 24 }}>
        <div>
          <h2 className="section-title">
            <span>Visibility Blind Spots</span>
            <span style={{ fontSize: '0.76rem', color: 'var(--text-tertiary)', fontWeight: 400 }}>
              What Turnstile does not claim to see
            </span>
          </h2>
          <div className="card-flush">
            <div className="inset-list">
              {summary.blind_spots.map((bs, idx) => (
                <div key={idx} className="list-row" style={{ alignItems: 'flex-start' }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 7, marginBottom: 3 }}>
                      <span
                        className={`status-dot ${
                          bs.area.startsWith('Rule Disabled') ? 'dot-high' : 'dot-neutral'
                        }`}
                      />
                      <strong style={{ fontSize: '0.86rem' }}>{bs.area}</strong>
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {bs.detail}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div>
          <h2 className="section-title">
            <span>System Invariants</span>
            <span style={{ fontSize: '0.76rem', color: 'var(--text-tertiary)', fontWeight: 400 }}>
              Enforced in code &amp; tests
            </span>
          </h2>
          <div className="card-flush">
            <div className="inset-list">
              {summary.invariants.map((inv, idx) => (
                <div key={idx} className="list-row" style={{ alignItems: 'flex-start' }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 7, marginBottom: 3 }}>
                      <span className="status-dot dot-ok" />
                      <strong style={{ fontSize: '0.86rem' }}>{inv.name}</strong>
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {inv.detail}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Highest Exposure Identities */}
      <div>
        <h2 className="section-title">
          <span>Identities by Exposure</span>
          <button type="button" className="btn btn-sm" onClick={() => onNavigate('identities')}>
            Inspect IAM Graph
          </button>
        </h2>
        <div
          tabIndex={0}
          role="region"
          aria-label="Identities ranked by blast radius"
          className="table-wrapper"
        >
          <table className="data-table">
            <thead>
              <tr>
                <th>Identity</th>
                <th>Provider</th>
                <th>Privilege</th>
                <th>Exposure</th>
                <th>Crown Jewels</th>
                <th>Alerts</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {summary.top_identities.map((id) => (
                <tr key={id.id}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{id.display_name}</div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                      {id.email ?? id.id}
                    </div>
                  </td>
                  <td>{id.provider === 'aws' ? 'AWS' : 'Okta'}</td>
                  <td style={{ textTransform: 'capitalize', color: 'var(--text-secondary)' }}>
                    {id.privilege_level}
                  </td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span className="tabular" style={{ fontWeight: 600 }}>
                        {id.blast_radius_score ?? 'Unknown'}
                      </span>
                      <SeverityBadge severity={id.blast_radius_tier} />
                    </div>
                  </td>
                  <td className="tabular">{id.crown_jewel_count}</td>
                  <td className="tabular">{id.alert_count}</td>
                  <td>
                    {id.is_quarantined ? (
                      <span className="status-pill">
                        <span className="status-dot dot-ok" /> Quarantined
                      </span>
                    ) : (
                      <span style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                        Active
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
