import { useEffect, useRef, useState } from 'react';
import { AlertCircle, CheckCircle2, Copy, Play, X } from 'lucide-react';
import { api } from '../api/client';
import type { DetectionRuleItem } from '../types/itdr';
import { SeverityBadge, SourceBadge } from '../components/SeverityBadge';

interface RulesPageProps {
  rules: DetectionRuleItem[];
  focusedRuleId?: string | null;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

type CodeFormat = 'yaml' | 'sigma' | 'sql' | 'spl';

const SAMPLE_TEST_EVENTS: Record<string, Record<string, unknown>[]> = {
  'ITDR-009': [
    {
      eventID: 'sample-root-login',
      eventTime: '2026-12-02T15:00:00Z',
      eventSource: 'signin.amazonaws.com',
      eventName: 'ConsoleLogin',
      sourceIPAddress: '203.0.113.88',
      userIdentity: { type: 'Root', arn: 'arn:aws:iam::123456789012:root' },
      responseElements: { ConsoleLogin: 'Success' },
    },
  ],
  'ITDR-005': [
    {
      eventID: 'sample-stop-trail',
      eventTime: '2026-12-02T15:00:00Z',
      eventSource: 'cloudtrail.amazonaws.com',
      eventName: 'StopLogging',
      sourceIPAddress: '45.155.205.91',
      userIdentity: {
        type: 'IAMUser',
        arn: 'arn:aws:iam::123456789012:user/marcus.reed@acme.io',
      },
      requestParameters: { name: 'org-master-trail' },
    },
  ],
};

export function RulesPage({ rules, focusedRuleId, onRefresh, onNotify }: RulesPageProps) {
  const [selectedRule, setSelectedRule] = useState<DetectionRuleItem | null>(null);
  const [codeFormat, setCodeFormat] = useState<CodeFormat>('yaml');
  const [testingRule, setTestingRule] = useState<DetectionRuleItem | null>(null);
  const [testJson, setTestJson] = useState('');
  const [testResult, setTestResult] = useState<{
    triggered: boolean;
    match_count: number;
    matches: Array<{ actor_id: string; summary: string }>;
  } | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    if (focusedRuleId) {
      const target = rules.find((r) => r.id === focusedRuleId);
      if (target) {
        setSelectedRule(target);
        return;
      }
    }
    if (!selectedRule && rules.length > 0) {
      setSelectedRule(rules[0]);
    } else if (selectedRule) {
      const updated = rules.find((r) => r.id === selectedRule.id);
      if (updated) setSelectedRule(updated);
    }
  }, [rules, focusedRuleId, selectedRule]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (testingRule && !dlg.open) {
      dlg.showModal();
    } else if (!testingRule && dlg.open) {
      dlg.close();
    }
  }, [testingRule]);

  const handleToggle = async (rule: DetectionRuleItem) => {
    await api.toggleRule(rule.id, !rule.enabled);
    onNotify(`${rule.id} ${!rule.enabled ? 'enabled' : 'disabled'}`);
    onRefresh();
  };

  const openTester = (rule: DetectionRuleItem) => {
    setTestingRule(rule);
    setTestResult(null);
    setTestError(null);
    const defaultEvents = SAMPLE_TEST_EVENTS[rule.id] ?? [
      {
        eventID: 'dryrun-01',
        eventTime: '2026-12-02T15:00:00Z',
        eventSource: 'iam.amazonaws.com',
        eventName: 'AttachUserPolicy',
        sourceIPAddress: '185.220.101.42',
        userIdentity: {
          type: 'AssumedRole',
          arn: 'arn:aws:sts::123456789012:assumed-role/PlatformDeployRole/alice.chen@acme.io',
        },
        requestParameters: {
          userName: 'svc-backup',
          policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess',
        },
      },
    ];
    setTestJson(JSON.stringify(defaultEvents, null, 2));
  };

  const runLiveTest = async () => {
    if (!testingRule) return;
    setTestError(null);
    setTestResult(null);
    try {
      const parsed = JSON.parse(testJson);
      const events = Array.isArray(parsed) ? parsed : parsed.Records ?? [parsed];
      const res = await api.testRule(testingRule.id, events);
      setTestResult(res);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'Invalid JSON input');
    }
  };

  const getDisplayedCode = (rule: DetectionRuleItem): string => {
    if (codeFormat === 'yaml') return rule.raw_yaml;
    return rule.transpiled_queries?.[codeFormat] ?? rule.raw_yaml;
  };

  const copyCode = async (rule: DetectionRuleItem) => {
    await navigator.clipboard.writeText(getDisplayedCode(rule));
    onNotify(`Copied ${codeFormat.toUpperCase()} rule query`);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Detection Rules</h1>
          <p className="page-subtitle">
            Declarative YAML detections continuously verified in CI, exportable across SIEM dialects
          </p>
        </div>
      </div>

      <div className="grid-incident">
        {/* Master Inset Grouped List */}
        <div className="card-flush">
          <div className="inset-list">
            {rules.map((rule) => {
              const isSelected = selectedRule?.id === rule.id;
              return (
                <div
                  key={rule.id}
                  className={`list-row interactive ${isSelected ? 'selected' : ''}`}
                  onClick={() => setSelectedRule(rule)}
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
                      <span
                        className="mono"
                        style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}
                      >
                        {rule.id}
                      </span>
                      <SeverityBadge severity={rule.severity} />
                      {rule.alert_hits > 0 && (
                        <span
                          style={{
                            fontSize: '0.75rem',
                            color: 'var(--sev-critical)',
                            fontWeight: 500,
                          }}
                        >
                          {rule.alert_hits} active
                        </span>
                      )}
                    </div>
                    <div style={{ fontWeight: 600, fontSize: '0.9rem', marginBottom: 4 }}>
                      {rule.name}
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      <span className="tag-subtle">{rule.rule_type}</span>
                      <span className="tag-subtle mono">{rule.mitre_attack.technique_id}</span>
                    </div>
                  </div>

                  <div
                    style={{ display: 'flex', alignItems: 'center', gap: 10, flexShrink: 0 }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <input
                      type="checkbox"
                      role="switch"
                      className="apple-switch"
                      checked={rule.enabled}
                      aria-label={`Enable ${rule.name}`}
                      onChange={() => void handleToggle(rule)}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Detail Sheet */}
        <div className="card" style={{ position: 'sticky', insetBlockStart: 24 }}>
          {selectedRule ? (
            <div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 12,
                  marginBottom: 12,
                }}
              >
                <div>
                  <div
                    style={{ fontSize: '0.78rem', color: 'var(--text-tertiary)' }}
                    className="mono"
                  >
                    {selectedRule.id} · {selectedRule.source_file}
                  </div>
                  <h2 style={{ margin: '4px 0 0', fontSize: '1.12rem', fontWeight: 600 }}>
                    {selectedRule.name}
                  </h2>
                </div>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => openTester(selectedRule)}
                >
                  <Play size={13} /> Test Rule
                </button>
              </div>

              <p style={{ fontSize: '0.86rem', color: 'var(--text-secondary)', marginTop: 0 }}>
                {selectedRule.description}
              </p>

              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 18 }}>
                {selectedRule.log_sources.map((s) => (
                  <SourceBadge key={s} source={s} />
                ))}
                <span className="tag-subtle">
                  {selectedRule.mitre_attack.tactic} ({selectedRule.mitre_attack.technique_id})
                </span>
              </div>

              <div style={{ marginBottom: 16 }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 600, marginBottom: 6 }}>
                  Triage Guidance
                </div>
                <ul
                  style={{
                    margin: 0,
                    paddingInlineStart: 18,
                    fontSize: '0.83rem',
                    color: 'var(--text-secondary)',
                  }}
                >
                  {selectedRule.triage_runbook.map((step, i) => (
                    <li key={i} style={{ marginBottom: 4 }}>
                      {step}
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    marginBottom: 8,
                    flexWrap: 'wrap',
                  }}
                >
                  <div className="segmented" role="group" aria-label="Rule query dialect">
                    {(
                      [
                        ['yaml', 'YAML'],
                        ['sigma', 'Sigma'],
                        ['sql', 'SQL'],
                        ['spl', 'Splunk SPL'],
                      ] as const
                    ).map(([fmt, label]) => (
                      <button
                        key={fmt}
                        type="button"
                        className="segment-btn"
                        aria-pressed={codeFormat === fmt}
                        onClick={() => setCodeFormat(fmt)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void copyCode(selectedRule)}
                  >
                    <Copy size={13} /> Copy
                  </button>
                </div>

                {codeFormat !== 'yaml' && (
                  <div
                    style={{
                      fontSize: '0.74rem',
                      color: 'var(--text-tertiary)',
                      marginBottom: 6,
                    }}
                  >
                    Starting-point query — verify field names against your SIEM schema before
                    deploying.
                  </div>
                )}

                <pre className="code-block" style={{ maxBlockSize: 330 }}>
                  {getDisplayedCode(selectedRule)}
                </pre>
              </div>
            </div>
          ) : (
            <div style={{ color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
              Select a rule to view its YAML definition and SIEM exports.
            </div>
          )}
        </div>
      </div>

      {/* Frosted Live Rule Tester Sheet */}
      <dialog
        ref={dialogRef}
        className="soc-dialog"
        aria-labelledby="rule-tester-title"
        onClose={() => setTestingRule(null)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        {testingRule && (
          <>
            <div className="dialog-header">
              <h1 id="rule-tester-title">Test {testingRule.id}</h1>
              <form method="dialog">
                <button type="submit" className="btn btn-sm" aria-label="Close">
                  <X size={14} /> Done
                </button>
              </form>
            </div>
            <div className="dialog-body">
              <p style={{ marginTop: 0, fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                Evaluate sample CloudTrail or Okta JSON events against{' '}
                <strong>{testingRule.name}</strong> without saving to the database.
              </p>
              <textarea
                className="textarea mono"
                rows={11}
                style={{ width: '100%', fontSize: '0.78rem', marginBottom: 12 }}
                value={testJson}
                onChange={(e) => setTestJson(e.target.value)}
                aria-label="Sample JSON events"
              />
              <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 14 }}>
                <button type="button" className="btn btn-primary" onClick={() => void runLiveTest()}>
                  Evaluate Events
                </button>
              </div>

              {testError && (
                <div
                  style={{
                    padding: 12,
                    borderRadius: 12,
                    background: 'color-mix(in srgb, var(--sev-critical) 10%, transparent)',
                    color: 'var(--sev-critical)',
                    fontSize: '0.84rem',
                  }}
                >
                  {testError}
                </div>
              )}

              {testResult && (
                <div
                  style={{
                    padding: 14,
                    borderRadius: 12,
                    background: 'var(--bg-window)',
                    border: '1px solid var(--border-hairline)',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      fontWeight: 600,
                      fontSize: '0.88rem',
                      marginBottom: 4,
                    }}
                  >
                    {testResult.triggered ? (
                      <>
                        <AlertCircle size={16} color="var(--sev-critical)" /> Triggered (
                        {testResult.match_count} match)
                      </>
                    ) : (
                      <>
                        <CheckCircle2 size={16} color="var(--ok)" /> No Match (Benign)
                      </>
                    )}
                  </div>
                  {testResult.matches.map((m, idx) => (
                    <div
                      key={idx}
                      style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginTop: 4 }}
                    >
                      {m.summary}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </dialog>
    </div>
  );
}
