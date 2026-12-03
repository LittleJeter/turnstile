import type { IncidentStatus, Severity } from '../types/itdr';

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const sev = severity.toLowerCase();
  const map: Record<string, { label: string; dot: string }> = {
    critical: { label: 'Critical', dot: 'dot-critical' },
    high: { label: 'High', dot: 'dot-high' },
    medium: { label: 'Medium', dot: 'dot-medium' },
    low: { label: 'Low', dot: 'dot-low' },
    unknown: { label: 'Unmapped', dot: 'dot-neutral' },
  };
  const item = map[sev] ?? { label: severity, dot: 'dot-neutral' };
  return (
    <span className="status-pill">
      <span className={`status-dot ${item.dot}`} />
      {item.label}
    </span>
  );
}

export function StatusBadge({ status }: { status: IncidentStatus | string }) {
  const map: Record<string, { label: string; dot: string }> = {
    open: { label: 'Open', dot: 'dot-critical' },
    investigating: { label: 'Investigating', dot: 'dot-high' },
    contained: { label: 'Contained', dot: 'dot-ok' },
    resolved_tp: { label: 'Resolved', dot: 'dot-low' },
    resolved_fp: { label: 'Dismissed', dot: 'dot-neutral' },
  };
  const item = map[status] ?? { label: status, dot: 'dot-neutral' };
  return (
    <span className="status-pill">
      <span className={`status-dot ${item.dot}`} />
      {item.label}
    </span>
  );
}

export function SourceBadge({ source }: { source: string }) {
  if (source === 'aws_cloudtrail' || source === 'aws') {
    return <span className="tag-subtle">AWS CloudTrail</span>;
  }
  if (source === 'okta') {
    return <span className="tag-subtle">Okta</span>;
  }
  return <span className="tag-subtle">{source}</span>;
}
