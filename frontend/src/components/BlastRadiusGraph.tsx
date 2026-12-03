import { useState } from 'react';
import type { BlastRadius, GraphNode } from '../types/itdr';
import { SeverityBadge } from './SeverityBadge';

const LAYER_ORDER: Record<GraphNode['node_type'], number> = {
  user: 0,
  group: 1,
  aws_role: 2,
  aws_policy: 3,
  resource: 4,
};

const NODE_META: Record<GraphNode['node_type'], { accent: string; label: string }> = {
  user: { accent: 'var(--accent)', label: 'Identity' },
  group: { accent: 'var(--indigo)', label: 'Okta Group' },
  aws_role: { accent: 'var(--sev-high)', label: 'IAM Role' },
  aws_policy: { accent: 'var(--text-secondary)', label: 'Policy' },
  resource: { accent: 'var(--sev-critical)', label: 'Resource' },
};

export function BlastRadiusGraph({ blast }: { blast: BlastRadius }) {
  const [selected, setSelected] = useState<GraphNode | null>(null);

  if (!blast.graph_nodes.length) {
    return (
      <div style={{ color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
        No IAM permission graph available for <code className="mono">{blast.actor_id}</code>.
      </div>
    );
  }

  const columns = new Map<number, GraphNode[]>();
  for (const node of blast.graph_nodes) {
    const col = LAYER_ORDER[node.node_type] ?? 2;
    const list = columns.get(col) ?? [];
    list.push(node);
    columns.set(col, list);
  }
  const sortedColKeys = [...columns.keys()].sort((a, b) => a - b);

  const colWidth = 182;
  const nodeW = 152;
  const nodeH = 50;
  const rowGap = 68;
  const padX = 20;
  const padY = 22;

  const maxRows = Math.max(...sortedColKeys.map((k) => columns.get(k)!.length), 1);
  const svgWidth = Math.max(sortedColKeys.length * colWidth + padX * 2, 540);
  const svgHeight = Math.max(maxRows * rowGap + padY * 2, 188);

  const positions = new Map<string, { x: number; y: number }>();
  sortedColKeys.forEach((colKey, colIdx) => {
    const items = columns.get(colKey)!;
    const totalHeight = (items.length - 1) * rowGap + nodeH;
    const startY = (svgHeight - totalHeight) / 2;
    items.forEach((node, rowIdx) => {
      positions.set(node.id, {
        x: padX + colIdx * colWidth,
        y: startY + rowIdx * rowGap,
      });
    });
  });

  const truncate = (s: string, max = 21) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

  return (
    <div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          marginBottom: 14,
          flexWrap: 'wrap',
          gap: 8,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span style={{ fontWeight: 600, fontSize: '0.96rem' }} className="tabular">
            Exposure Score {blast.score}/100
          </span>
          <SeverityBadge severity={blast.tier} />
        </div>
        <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
          {blast.reachable_crown_jewels.length} sensitive resource(s) reachable
        </span>
      </div>

      <div
        style={{
          overflowX: 'auto',
          background: 'var(--bg-window)',
          border: '1px solid var(--border-hairline)',
          borderRadius: 14,
          padding: 8,
        }}
      >
        <svg
          width={svgWidth}
          height={svgHeight}
          viewBox={`0 0 ${svgWidth} ${svgHeight}`}
          role="img"
          aria-label="IAM Identity Blast-Radius Graph"
        >
          {blast.graph_edges.map((edge) => {
            const from = positions.get(edge.source);
            const to = positions.get(edge.target);
            if (!from || !to) return null;
            const x1 = from.x + nodeW;
            const y1 = from.y + nodeH / 2;
            const x2 = to.x;
            const y2 = to.y + nodeH / 2;
            const mx = (x1 + x2) / 2;
            return (
              <path
                key={edge.id}
                d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke="var(--border-hairline)"
                strokeWidth={1.75}
              />
            );
          })}

          {blast.graph_nodes.map((node) => {
            const pos = positions.get(node.id);
            if (!pos) return null;
            const meta = NODE_META[node.node_type] ?? NODE_META.user;
            const isSelected = selected?.id === node.id;
            const dotColor = node.is_quarantined
              ? 'var(--ok)'
              : node.node_type === 'resource' && node.privilege_level !== 'crown_jewel'
                ? 'var(--text-tertiary)'
                : meta.accent;

            return (
              <g
                key={node.id}
                transform={`translate(${pos.x}, ${pos.y})`}
                onClick={() => setSelected(node)}
                style={{ cursor: 'pointer' }}
              >
                <rect
                  width={nodeW}
                  height={nodeH}
                  rx={11}
                  fill="var(--surface-primary)"
                  stroke={isSelected ? 'var(--accent)' : 'var(--border-hairline)'}
                  strokeWidth={isSelected ? 2 : 1}
                />
                <circle cx={14} cy={17} r={3.5} fill={dotColor} />
                <text
                  x={23}
                  y={20}
                  fill="var(--text-secondary)"
                  fontSize="9.5"
                  fontWeight="500"
                >
                  {node.is_quarantined ? 'Quarantined' : meta.label}
                </text>
                <text
                  x={12}
                  y={37}
                  fill="var(--text-primary)"
                  fontSize="11"
                  fontWeight="600"
                >
                  {truncate(node.display_name.replace(/^(Policy|AWS Role|Okta):\s*/, ''))}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selected && (
        <div
          style={{
            marginTop: 12,
            padding: '12px 14px',
            background: 'var(--bg-window)',
            border: '1px solid var(--border-hairline)',
            borderRadius: 12,
            fontSize: '0.82rem',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <strong>{selected.display_name}</strong>
            <span className="tag-subtle tabular">Criticality {selected.criticality}/100</span>
          </div>
          <div style={{ color: 'var(--text-secondary)', marginTop: 4 }}>
            {selected.provider.toUpperCase()} · {selected.privilege_level}
            {selected.is_quarantined && ' · Quarantined'}
          </div>
        </div>
      )}

      {blast.paths.length > 0 && (
        <div style={{ marginTop: 14 }}>
          <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: 6 }}>
            Access Paths
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {blast.paths.slice(0, 3).map((path, idx) => (
              <div
                key={idx}
                style={{
                  fontSize: '0.78rem',
                  padding: '8px 12px',
                  background: 'var(--bg-window)',
                  borderRadius: 9,
                  border: '1px solid var(--border-hairline)',
                  color: 'var(--text-secondary)',
                  overflowX: 'auto',
                  whiteSpace: 'nowrap',
                }}
              >
                {path.map((p) => p.display_name.replace(/^(Policy|AWS Role|Okta):\s*/, '')).join('  ›  ')}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
