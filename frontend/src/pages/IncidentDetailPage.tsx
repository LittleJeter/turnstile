import { useEffect, useRef, useState } from 'react';
import { CheckCircle2, ChevronLeft, Copy, Download, RotateCcw, X } from 'lucide-react';
import { api } from '../api/client';
import type { IncidentDetail, NormalizedEvent, PlaybookCatalogItem } from '../types/itdr';
import { BlastRadiusGraph } from '../components/BlastRadiusGraph';
import { SeverityBadge, SourceBadge, StatusBadge } from '../components/SeverityBadge';

interface IncidentDetailPageProps {
  incidentId: number;
  onBack: () => void;
  onNotify: (msg: string) => void;
  onRefreshGlobal: () => void;
}

const TRIAGE_STATES = [
  { value: 'open', label: 'Open' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'contained', label: 'Contained' },
  { value: 'resolved_tp', label: 'Resolved' },
  { value: 'resolved_fp', label: 'Dismiss' },
];

export function IncidentDetailPage({
  incidentId,
  onBack,
  onNotify,
  onRefreshGlobal,
}: IncidentDetailPageProps) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [catalog, setCatalog] = useState<PlaybookCatalogItem[]>([]);
  const [noteText, setNoteText] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [inspectedEvent, setInspectedEvent] = useState<NormalizedEvent | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);

  const loadDetail = async () => {
    const [d, cat] = await Promise.all([
      api.getIncidentDetail(incidentId),
      api.getPlaybookCatalog(),
    ]);
    setDetail(d);
    setCatalog(cat);
  };

  useEffect(() => {
    void loadDetail();
  }, [incidentId]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (inspectedEvent && !dlg.open) {
      dlg.showModal();
    } else if (!inspectedEvent && dlg.open) {
      dlg.close();
    }
  }, [inspectedEvent]);

  const handleStatusChange = async (newStatus: string) => {
    if (!detail) return;
    await api.updateIncident(detail.id, { status: newStatus });
    onNotify(`Updated status to ${newStatus}`);
    await loadDetail();
    onRefreshGlobal();
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !noteText.trim()) return;
    await api.updateIncident(detail.id, { note: noteText.trim() });
    setNoteText('');
    onNotify('Note added');
    await loadDetail();
  };

  const handleExecutePlaybook = async (actionType: string, alertId?: number) => {
    if (!detail) return;
    setBusyAction(actionType);
    try {
      const exec = await api.executePlaybook({
        incident_id: detail.id,
        alert_id: alertId,
        actor_id: detail.actor_id,
        action_type: actionType,
      });
      onNotify(`Logged on alert(s): ${exec.action_label}`);
      await loadDetail();
      onRefreshGlobal();
    } finally {
      setBusyAction(null);
    }
  };

  const handleExport = async () => {
    if (!detail) return;
    const md = await api.exportIncidentMarkdown(detail.id);
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `turnstile-incident-${detail.id}.md`;
    a.click();
    URL.revokeObjectURL(url);
    onNotify(`Exported report #${detail.id}`);
  };

  const copyText = async (text: string) => {
    await navigator.clipboard.writeText(text);
    onNotify('Copied command');
  };

  if (!detail) {
    return (
      <div className="card" style={{ color: 'var(--text-secondary)' }}>
        Loading incident…
      </div>
    );
  }

  const identity = detail.blast_radius.identity;
  const isQuarantined = Boolean(identity?.is_suspended || identity?.quarantine_policy_attached);

  return (
    <div>
      <button
        type="button"
        onClick={onBack}
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: 3,
          background: 'none',
          border: 'none',
          color: 'var(--accent)',
          fontSize: '0.88rem',
          fontWeight: 500,
          padding: 0,
          marginBottom: 14,
          cursor: 'pointer',
          fontFamily: 'inherit',
        }}
      >
        <ChevronLeft size={17} /> Incidents
      </button>

      <div className="page-header">
        <div>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              marginBottom: 8,
              flexWrap: 'wrap',
            }}
          >
            <SeverityBadge severity={detail.severity} />
            <StatusBadge status={detail.status} />
            <span style={{ fontSize: '0.8rem', color: 'var(--text-tertiary)' }}>
              Incident #{detail.id}
            </span>
          </div>
          <h1>{detail.title}</h1>
          <p className="page-subtitle">{detail.summary}</p>
        </div>

        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <div className="segmented" role="group" aria-label="Incident triage status">
            {TRIAGE_STATES.map((st) => (
              <button
                key={st.value}
                type="button"
                className="segment-btn"
                aria-pressed={detail.status === st.value}
                onClick={() => void handleStatusChange(st.value)}
              >
                {st.label}
              </button>
            ))}
          </div>
          <button type="button" className="btn" onClick={() => void handleExport()}>
            <Download size={14} /> Export
          </button>
        </div>
      </div>

      <div className="grid-incident">
        {/* Left Column */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
          <div>
            <h2 className="section-title">
              <span>Identity Exposure</span>
              {!detail.blast_radius.is_known_identity ? (
                <span className="status-pill">
                  <span className="status-dot dot-neutral" /> Unmapped Principal
                </span>
              ) : isQuarantined ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="status-pill">
                    <span className="status-dot dot-ok" /> Quarantined
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleExecutePlaybook('restore_identity_access')}
                  >
                    <RotateCcw size={12} /> Lift Quarantine
                  </button>
                </div>
              ) : (
                <span className="status-pill">
                  <span className="status-dot dot-critical" /> Uncontained
                </span>
              )}
            </h2>
            <div className="card">
              <BlastRadiusGraph blast={detail.blast_radius} />
            </div>
          </div>

          <div>
            <h2 className="section-title">Correlated Detections ({detail.alerts.length})</h2>
            <div className="card-flush">
              <div className="inset-list">
                {detail.alerts.map((alert) => (
                  <div key={alert.id} className="list-row" style={{ alignItems: 'flex-start' }}>
                    <div style={{ width: '100%' }}>
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 8,
                          marginBottom: 4,
                          flexWrap: 'wrap',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <SeverityBadge severity={alert.severity} />
                          <strong style={{ fontSize: '0.88rem' }}>{alert.rule_name}</strong>
                        </div>
                        {alert.actions_taken?.length > 0 && (
                          <span className="status-pill">
                            <span className="status-dot dot-ok" />
                            {alert.actions_taken.length}{' '}
                            {alert.actions_taken.length === 1 ? 'action logged' : 'actions logged'}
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
                        {alert.summary}
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <span className="tag-subtle mono">{alert.rule_id}</span>
                        <span className="tag-subtle mono">{alert.mitre_technique_id}</span>
                        {alert.source_types.map((s) => (
                          <SourceBadge key={s} source={s} />
                        ))}
                      </div>

                      {alert.actions_taken?.length > 0 && (
                        <div
                          style={{
                            marginTop: 10,
                            padding: '9px 12px',
                            borderRadius: 10,
                            background: 'var(--bg-window)',
                            border: '1px solid var(--border-hairline)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: 6,
                          }}
                        >
                          {alert.actions_taken.map((act, idx) => (
                            <div
                              key={`${act.execution_id}-${idx}`}
                              style={{
                                display: 'flex',
                                alignItems: 'flex-start',
                                gap: 8,
                                fontSize: '0.79rem',
                              }}
                            >
                              {act.is_restore ? (
                                <RotateCcw
                                  size={14}
                                  color="var(--accent)"
                                  style={{ flexShrink: 0, marginTop: 2 }}
                                />
                              ) : (
                                <CheckCircle2
                                  size={14}
                                  color="var(--ok)"
                                  style={{ flexShrink: 0, marginTop: 2 }}
                                />
                              )}
                              <div style={{ minWidth: 0 }}>
                                <div style={{ fontWeight: 600 }}>
                                  {act.action_label}{' '}
                                  <span
                                    style={{
                                      fontWeight: 400,
                                      color: 'var(--text-tertiary)',
                                      fontSize: '0.74rem',
                                    }}
                                  >
                                    ·{' '}
                                    {new Date(act.executed_at).toLocaleTimeString([], {
                                      hour: '2-digit',
                                      minute: '2-digit',
                                      second: '2-digit',
                                    })}{' '}
                                    by {act.executed_by}
                                  </span>
                                </div>
                                <div style={{ color: 'var(--text-secondary)' }}>{act.summary}</div>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div>
            <h2 className="section-title">
              <span>Activity Timeline</span>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', fontWeight: 400 }}>
                {detail.timeline_events.length} OCSF events
              </span>
            </h2>
            <div className="card">
              <div className="timeline">
                {detail.timeline_events.map((ev) => (
                  <div key={ev.event_uid} className="timeline-row">
                    <div className="timeline-rail">
                      <span
                        className={`status-dot ${
                          ev.status === 'FAILURE' ? 'dot-high' : 'dot-low'
                        }`}
                      />
                    </div>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 12,
                      }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: 8,
                            marginBottom: 3,
                            flexWrap: 'wrap',
                          }}
                        >
                          <strong className="mono" style={{ fontSize: '0.85rem' }}>
                            {ev.activity_name}
                          </strong>
                          <SourceBadge source={ev.source_type} />
                          {ev.status === 'FAILURE' && (
                            <span style={{ fontSize: '0.74rem', color: 'var(--sev-high)' }}>
                              Rejected
                            </span>
                          )}
                        </div>
                        <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                          {new Date(ev.event_time).toLocaleTimeString([], {
                            hour: '2-digit',
                            minute: '2-digit',
                            second: '2-digit',
                          })}
                          {ev.src_ip ? ` · ${ev.src_ip}` : ''}
                          {ev.geo_city ? ` (${ev.geo_city}, ${ev.geo_country})` : ''}
                          {ev.target_resource ? ` · ${ev.target_resource}` : ''}
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setInspectedEvent(ev)}
                      >
                        Inspect
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Response Actions & Notes */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
          <div>
            <h2 className="section-title">
              <span>Response Actions</span>
              <span className="tag-subtle">Simulated Dry-Run</span>
            </h2>
            <div className="card-flush">
              <div className="inset-list">
                {catalog.map((pb) => (
                  <div
                    key={pb.action_type}
                    className="list-row"
                    style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>{pb.label}</div>
                      <div
                        style={{
                          fontSize: '0.79rem',
                          color: 'var(--text-secondary)',
                          marginTop: 2,
                        }}
                      >
                        {pb.description}
                      </div>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <SourceBadge source={pb.provider} />
                      <button
                        type="button"
                        className="btn btn-tinted-danger btn-sm"
                        disabled={busyAction !== null}
                        onClick={() => void handleExecutePlaybook(pb.action_type)}
                      >
                        {busyAction === pb.action_type ? 'Running…' : 'Run Containment'}
                      </button>
                    </div>
                  </div>
                ))}

                {isQuarantined && (
                  <div
                    className="list-row"
                    style={{ flexDirection: 'column', alignItems: 'stretch', gap: 8 }}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>
                        Lift Quarantine &amp; Restore Access
                      </div>
                      <div style={{ fontSize: '0.79rem', color: 'var(--text-secondary)', marginTop: 2 }}>
                        Reverses simulated suspension and moves incident back to Investigating.
                      </div>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyAction !== null}
                        onClick={() => void handleExecutePlaybook('restore_identity_access')}
                      >
                        <RotateCcw size={13} /> Restore Access
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>

          {detail.playbooks.length > 0 && (
            <div>
              <h2 className="section-title">Containment Log ({detail.playbooks.length})</h2>
              <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                {detail.playbooks.map((exec) => (
                  <div key={exec.id}>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        marginBottom: 4,
                      }}
                    >
                      <strong style={{ fontSize: '0.85rem' }}>{exec.action_label}</strong>
                      <span className="status-pill">
                        <span
                          className={`status-dot ${
                            exec.status === 'simulated_restore' ? 'dot-low' : 'dot-ok'
                          }`}
                        />
                        {exec.status === 'simulated_restore' ? 'Restored' : 'Simulated'}
                      </span>
                    </div>
                    <div
                      style={{
                        fontSize: '0.8rem',
                        color: 'var(--text-secondary)',
                        marginBottom: 8,
                      }}
                    >
                      {exec.summary}
                    </div>
                    {exec.generated_artifacts.cli_commands?.map((cmd, idx) => (
                      <div key={idx} style={{ position: 'relative', marginBottom: 6 }}>
                        <pre className="code-block" style={{ paddingInlineEnd: 38 }}>
                          {cmd}
                        </pre>
                        <button
                          type="button"
                          className="btn btn-sm"
                          aria-label="Copy remediation command"
                          onClick={() => void copyText(cmd)}
                          style={{
                            position: 'absolute',
                            insetBlockStart: 7,
                            insetInlineEnd: 7,
                            padding: '4px 8px',
                          }}
                        >
                          <Copy size={13} />
                        </button>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </div>
          )}

          <div>
            <h2 className="section-title">Notes ({detail.notes.length})</h2>
            <div className="card">
              <form
                onSubmit={(e) => void handleAddNote(e)}
                style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
              >
                <textarea
                  className="textarea"
                  rows={3}
                  placeholder="Add an investigation note…"
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                />
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  style={{ alignSelf: 'flex-end' }}
                >
                  Save Note
                </button>
              </form>

              {detail.notes.length > 0 && (
                <div
                  style={{
                    marginTop: 14,
                    paddingTop: 14,
                    borderTop: '1px solid var(--border-hairline)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 10,
                  }}
                >
                  {detail.notes.map((n, idx) => (
                    <div key={idx} style={{ fontSize: '0.83rem' }}>
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          color: 'var(--text-tertiary)',
                          fontSize: '0.75rem',
                          marginBottom: 2,
                        }}
                      >
                        <span>{n.author}</span>
                        <span>{new Date(n.created_at).toLocaleString()}</span>
                      </div>
                      <div>{n.text}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Frosted Modal Sheet for Raw Event Payload */}
      <dialog
        ref={dialogRef}
        className="soc-dialog"
        aria-labelledby="event-inspector-title"
        onClose={() => setInspectedEvent(null)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        {inspectedEvent && (
          <>
            <div className="dialog-header">
              <h1 id="event-inspector-title">{inspectedEvent.activity_name}</h1>
              <form method="dialog">
                <button type="submit" className="btn btn-sm" aria-label="Close">
                  <X size={14} /> Done
                </button>
              </form>
            </div>
            <div className="dialog-body">
              <div style={{ marginBottom: 14, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <SourceBadge source={inspectedEvent.source_type} />
                <span className="tag-subtle">
                  OCSF {inspectedEvent.ocsf_class_uid} · {inspectedEvent.ocsf_class_name}
                </span>
                <span className="tag-subtle mono">{inspectedEvent.event_uid}</span>
              </div>
              <pre className="code-block">
                {JSON.stringify(inspectedEvent.raw_event, null, 2)}
              </pre>
            </div>
          </>
        )}
      </dialog>
    </div>
  );
}
