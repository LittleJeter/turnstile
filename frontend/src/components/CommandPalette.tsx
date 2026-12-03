import { useEffect, useMemo, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import type { DetectionRuleItem, IdentityListItem, IncidentSummary } from '../types/itdr';

export interface CommandItem {
  id: string;
  group: string;
  label: string;
  sublabel?: string;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  incidents: IncidentSummary[];
  rules: DetectionRuleItem[];
  identities: IdentityListItem[];
  onNavigate: (tab: string) => void;
  onSelectIncident: (id: number) => void;
  onSelectRule: (ruleId: string) => void;
  onSelectIdentity: (actorKey: string) => void;
  onSetScheme: (scheme: 'system' | 'light' | 'dark') => void;
}

export function CommandPalette({
  open,
  onClose,
  incidents,
  rules,
  identities,
  onNavigate,
  onSelectIncident,
  onSelectRule,
  onSelectIdentity,
  onSetScheme,
}: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      setQuery('');
      setActiveIndex(0);
      dlg.showModal();
      requestAnimationFrame(() => inputRef.current?.focus());
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  const items: CommandItem[] = useMemo(() => {
    const nav: CommandItem[] = [
      { id: 'nav-overview', group: 'Navigate', label: 'Overview', onSelect: () => onNavigate('dashboard') },
      { id: 'nav-incidents', group: 'Navigate', label: 'Incidents', onSelect: () => onNavigate('incidents') },
      { id: 'nav-alerts', group: 'Navigate', label: 'Detections', onSelect: () => onNavigate('alerts') },
      { id: 'nav-rules', group: 'Navigate', label: 'Detection Rules', onSelect: () => onNavigate('rules') },
      { id: 'nav-identities', group: 'Navigate', label: 'Identities', onSelect: () => onNavigate('identities') },
      { id: 'nav-ingest', group: 'Navigate', label: 'Simulator & Import', onSelect: () => onNavigate('ingest') },
    ];

    const incItems: CommandItem[] = incidents.map((inc) => ({
      id: `inc-${inc.id}`,
      group: 'Incidents',
      label: `#${inc.id} ${inc.actor_display}`,
      sublabel: `${inc.severity} · ${inc.status}`,
      onSelect: () => onSelectIncident(inc.id),
    }));

    const ruleItems: CommandItem[] = rules.map((r) => ({
      id: `rule-${r.id}`,
      group: 'Rules',
      label: `${r.id}: ${r.name}`,
      sublabel: r.mitre_attack.technique_id,
      onSelect: () => onSelectRule(r.id),
    }));

    const idItems: CommandItem[] = identities.map((id) => ({
      id: `id-${id.id}`,
      group: 'Identities',
      label: id.display_name,
      sublabel: id.email ?? id.provider.toUpperCase(),
      onSelect: () => onSelectIdentity(id.email ?? id.id),
    }));

    const actions: CommandItem[] = [
      { id: 'act-light', group: 'Appearance', label: 'Switch to Light Mode', onSelect: () => onSetScheme('light') },
      { id: 'act-dark', group: 'Appearance', label: 'Switch to Dark Mode', onSelect: () => onSetScheme('dark') },
      { id: 'act-sys', group: 'Appearance', label: 'Use System Appearance', onSelect: () => onSetScheme('system') },
    ];

    return [...nav, ...incItems, ...ruleItems, ...idItems, ...actions];
  }, [incidents, rules, identities, onNavigate, onSelectIncident, onSelectRule, onSelectIdentity, onSetScheme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 14);
    return items
      .filter(
        (it) =>
          it.label.toLowerCase().includes(q) ||
          it.group.toLowerCase().includes(q) ||
          (it.sublabel && it.sublabel.toLowerCase().includes(q)),
      )
      .slice(0, 16);
  }, [items, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((i) => (filtered.length ? (i - 1 + filtered.length) % filtered.length : 0));
    } else if (e.key === 'Enter' && filtered[activeIndex]) {
      e.preventDefault();
      filtered[activeIndex].onSelect();
      onClose();
    }
  };

  return (
    <dialog
      ref={dialogRef}
      className="soc-dialog"
      style={{ maxWidth: 560 }}
      aria-label="Spotlight Command Palette"
      onClose={onClose}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 10,
          padding: '14px 18px',
          borderBottom: '1px solid var(--border-hairline)',
        }}
      >
        <Search size={17} color="var(--text-tertiary)" />
        <input
          ref={inputRef}
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Jump to incident, rule, identity, or command…"
          aria-label="Command search"
          style={{
            flex: 1,
            background: 'transparent',
            border: 'none',
            outline: 'none',
            color: 'var(--text-primary)',
            fontSize: '0.96rem',
            fontFamily: 'inherit',
          }}
        />
        <kbd
          style={{
            fontSize: '0.72rem',
            padding: '2px 6px',
            borderRadius: 5,
            background: 'var(--fill-subtle)',
            color: 'var(--text-secondary)',
          }}
        >
          esc
        </kbd>
      </div>

      <div style={{ maxHeight: 380, overflowY: 'auto', padding: 6 }}>
        {filtered.length === 0 ? (
          <div style={{ padding: 24, textAlign: 'center', color: 'var(--text-secondary)', fontSize: '0.86rem' }}>
            No matching items
          </div>
        ) : (
          filtered.map((item, idx) => {
            const isActive = idx === activeIndex;
            return (
              <button
                key={item.id}
                type="button"
                onMouseEnter={() => setActiveIndex(idx)}
                onClick={() => {
                  item.onSelect();
                  onClose();
                }}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                  width: '100%',
                  padding: '9px 12px',
                  border: 'none',
                  borderRadius: 9,
                  background: isActive ? 'var(--accent)' : 'transparent',
                  color: isActive ? '#ffffff' : 'var(--text-primary)',
                  fontFamily: 'inherit',
                  fontSize: '0.86rem',
                  textAlign: 'start',
                  cursor: 'pointer',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                  <span
                    style={{
                      fontSize: '0.72rem',
                      opacity: isActive ? 0.85 : 0.55,
                      minWidth: 68,
                    }}
                  >
                    {item.group}
                  </span>
                  <span
                    style={{
                      fontWeight: 500,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {item.label}
                  </span>
                </div>
                {item.sublabel && (
                  <span
                    className="mono"
                    style={{
                      fontSize: '0.74rem',
                      opacity: isActive ? 0.9 : 0.6,
                      flexShrink: 0,
                    }}
                  >
                    {item.sublabel}
                  </span>
                )}
              </button>
            );
          })
        )}
      </div>
    </dialog>
  );
}
