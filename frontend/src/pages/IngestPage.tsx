import { useEffect, useState } from 'react';
import { Play, RotateCcw, Upload } from 'lucide-react';
import { api } from '../api/client';
import type { IngestResult, ScenarioItem } from '../types/itdr';

interface IngestPageProps {
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onSelectIncident: (id: number) => void;
}

const SAMPLE_CLOUDTRAIL_UPLOAD = JSON.stringify(
  {
    Records: [
      {
        eventID: 'custom-demo-trail-01',
        eventTime: new Date().toISOString(),
        eventSource: 'cloudtrail.amazonaws.com',
        eventName: 'DeleteTrail',
        sourceIPAddress: '45.155.205.91',
        userAgent: 'aws-cli/2.17.0',
        userIdentity: {
          type: 'IAMUser',
          arn: 'arn:aws:iam::123456789012:user/marcus.reed@acme.io',
          userName: 'marcus.reed@acme.io',
        },
        requestParameters: {
          name: 'arn:aws:cloudtrail:us-east-1:123456789012:trail/org-master-trail',
        },
      },
    ],
  },
  null,
  2,
);

export function IngestPage({ onRefresh, onNotify, onSelectIncident }: IngestPageProps) {
  const [scenarios, setScenarios] = useState<ScenarioItem[]>([]);
  const [rawJson, setRawJson] = useState(SAMPLE_CLOUDTRAIL_UPLOAD);
  const [lastResult, setLastResult] = useState<IngestResult | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .getScenarios()
      .then(setScenarios)
      .catch(() => {});
  }, []);

  const runScenario = async (id: string) => {
    setBusy(true);
    try {
      const res = await api.replayScenario(id);
      setLastResult(res);
      onNotify(`${res.events_ingested} events ingested · ${res.alerts_created} alerts created`);
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Replay failed');
    } finally {
      setBusy(false);
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    try {
      const res = await api.uploadLogFile(file);
      setLastResult(res);
      onNotify(`Imported ${file.name} (${res.events_ingested} events)`);
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  const handlePasteIngest = async () => {
    setBusy(true);
    try {
      const parsed = JSON.parse(rawJson);
      const res = await api.ingestRawJson(parsed);
      setLastResult(res);
      onNotify(`Analyzed ${res.events_ingested} event(s)`);
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Invalid JSON');
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async (reseed: boolean) => {
    setBusy(true);
    try {
      await api.resetDemo(reseed);
      setLastResult(null);
      onNotify(reseed ? 'Workspace reset to default scenarios' : 'Telemetry cleared');
      onRefresh();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Simulator &amp; Import</h1>
          <p className="page-subtitle">
            Replay multi-stage attack chains or import AWS CloudTrail and Okta JSON logs
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={() => void handleReset(false)}
          >
            Clear Data
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={() => void handleReset(true)}
          >
            <RotateCcw size={14} /> Reset Demo
          </button>
        </div>
      </div>

      {lastResult && (
        <div
          className="card"
          style={{
            marginBottom: 20,
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 12,
          }}
        >
          <div style={{ fontSize: '0.88rem' }}>
            Normalized <strong>{lastResult.events_ingested}</strong> event(s)
            {lastResult.events_skipped_duplicate > 0
              ? ` (${lastResult.events_skipped_duplicate} duplicate skipped)`
              : ''}{' '}
            · <strong>{lastResult.alerts_created}</strong> new detection(s).
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            {lastResult.incidents_affected.map((incId) => (
              <button
                key={incId}
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => onSelectIncident(incId)}
              >
                Open Incident #{incId}
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="grid-2">
        <div>
          <h2 className="section-title">Scenarios</h2>
          <div className="card-flush">
            <div className="inset-list">
              {scenarios.map((sc) => (
                <div
                  key={sc.id}
                  className="list-row"
                  style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                    <strong style={{ fontSize: '0.92rem' }}>{sc.name}</strong>
                    <span className="tag-subtle tabular">{sc.event_count} events</span>
                  </div>
                  <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                    {sc.description}
                  </div>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 8,
                      flexWrap: 'wrap',
                    }}
                  >
                    <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                      {sc.expected_rules.length > 0 ? (
                        sc.expected_rules.map((r) => (
                          <span key={r} className="tag-subtle mono">
                            {r}
                          </span>
                        ))
                      ) : (
                        <span className="status-pill">
                          <span className="status-dot dot-ok" /> Benign Baseline
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() => void runScenario(sc.id)}
                    >
                      <Play size={12} /> Replay
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div>
          <h2 className="section-title">Import Logs</h2>
          <div className="card">
            <label
              style={{
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                gap: 6,
                padding: '22px 16px',
                borderRadius: 12,
                border: '1px dashed var(--border-hairline)',
                background: 'var(--bg-window)',
                cursor: 'pointer',
                marginBottom: 16,
                textAlign: 'center',
              }}
            >
              <Upload size={20} color="var(--accent)" />
              <span style={{ fontSize: '0.86rem', fontWeight: 500 }}>
                Choose CloudTrail or Okta JSON / NDJSON file
              </span>
              <span style={{ fontSize: '0.76rem', color: 'var(--text-tertiary)' }}>
                Up to 10 MB · Parsed locally in OCSF format
              </span>
              <input
                type="file"
                accept=".json,.ndjson,.jsonl,.log"
                onChange={(e) => void handleFileUpload(e)}
                disabled={busy}
                style={{ display: 'none' }}
              />
            </label>

            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: 6 }}>
              Or paste JSON payload
            </div>
            <textarea
              className="textarea mono"
              rows={11}
              style={{ width: '100%', fontSize: '0.78rem', marginBottom: 12 }}
              value={rawJson}
              onChange={(e) => setRawJson(e.target.value)}
              aria-label="Raw CloudTrail or Okta JSON payload"
            />
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void handlePasteIngest()}
              >
                Import &amp; Analyze
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
