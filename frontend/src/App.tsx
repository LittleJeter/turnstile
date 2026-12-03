import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Bell,
  Code2,
  Fingerprint,
  LayoutGrid,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  UploadCloud,
  Users,
  X,
} from 'lucide-react';
import { api } from './api/client';
import type {
  AlertItem,
  DashboardSummary,
  DetectionRuleItem,
  IdentityListItem,
  IncidentSummary,
} from './types/itdr';
import { CommandPalette } from './components/CommandPalette';
import { DashboardPage } from './pages/DashboardPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { IncidentDetailPage } from './pages/IncidentDetailPage';
import { AlertsPage } from './pages/AlertsPage';
import { RulesPage } from './pages/RulesPage';
import { IdentitiesPage } from './pages/IdentitiesPage';
import { IngestPage } from './pages/IngestPage';

type Tab = 'dashboard' | 'incidents' | 'alerts' | 'rules' | 'identities' | 'ingest';
type SchemeChoice = 'system' | 'light' | 'dark';

function readStoredScheme(): SchemeChoice {
  try {
    const val = localStorage.getItem('color-scheme');
    if (val === 'light' || val === 'dark') return val;
  } catch {
    // ignore storage errors
  }
  return 'system';
}

function applyScheme(choice: SchemeChoice) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute('content', choice === 'system' ? 'light dark' : choice);
  }
  try {
    if (choice === 'system') {
      localStorage.removeItem('color-scheme');
    } else {
      localStorage.setItem('color-scheme', choice);
    }
  } catch {
    // ignore storage errors
  }
}

export function App() {
  const [tab, setTab] = useState<Tab>('dashboard');
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(null);
  const [focusedRuleId, setFocusedRuleId] = useState<string | null>(null);
  const [focusedIdentityKey, setFocusedIdentityKey] = useState<string | null>(null);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [rules, setRules] = useState<DetectionRuleItem[]>([]);
  const [identities, setIdentities] = useState<IdentityListItem[]>([]);
  const [toast, setToast] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [scheme, setScheme] = useState<SchemeChoice>(() => readStoredScheme());
  const [systemIsDark, setSystemIsDark] = useState(
    () => typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches,
  );
  const settingsDialogRef = useRef<HTMLDialogElement>(null);

  // Global ⌘K / Ctrl+K Spotlight shortcut
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    const mql = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (e: MediaQueryListEvent) => setSystemIsDark(e.matches);
    mql.addEventListener('change', onChange);
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'color-scheme') {
        const next = readStoredScheme();
        setScheme(next);
        applyScheme(next);
      }
    };
    window.addEventListener('storage', onStorage);
    return () => {
      mql.removeEventListener('change', onChange);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  useEffect(() => {
    const dlg = settingsDialogRef.current;
    if (!dlg) return;
    if (settingsOpen && !dlg.open) {
      dlg.showModal();
    } else if (!settingsOpen && dlg.open) {
      dlg.close();
    }
  }, [settingsOpen]);

  const handleSchemeSelect = (next: SchemeChoice) => {
    setScheme(next);
    applyScheme(next);
  };

  const notify = useCallback((msg: string) => {
    setToast(msg);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3500);
    return () => clearTimeout(t);
  }, [toast]);

  const refreshAll = useCallback(async () => {
    try {
      setError(null);
      const [s, inc, al, ru, id] = await Promise.all([
        api.getDashboard(),
        api.getIncidents(),
        api.getAlerts(),
        api.getRules(),
        api.getIdentities(),
      ]);
      setSummary(s);
      setIncidents(inc);
      setAlerts(al);
      setRules(ru);
      setIdentities(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Turnstile backend API');
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const openIncident = (id: number) => {
    setSelectedIncidentId(id);
    setTab('incidents');
  };

  const handleNav = (next: string) => {
    setSelectedIncidentId(null);
    setTab(next as Tab);
  };

  const openCount = summary?.kpis.open_incidents ?? 0;

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Fingerprint size={18} strokeWidth={2} />
          </div>
          <div>
            <div className="brand-title">Turnstile</div>
            <div className="brand-sub">Identity Security</div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '7px 11px',
            borderRadius: 9,
            border: '1px solid var(--border-hairline)',
            background: 'var(--fill-subtle)',
            color: 'var(--text-secondary)',
            fontSize: '0.81rem',
            fontFamily: 'inherit',
            cursor: 'pointer',
          }}
          aria-label="Open Spotlight Command Palette"
        >
          <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <Search size={14} /> Search
          </span>
          <kbd style={{ fontSize: '0.72rem', opacity: 0.8 }}>⌘K</kbd>
        </button>

        <div>
          <div className="sidebar-section-label">Monitor</div>
          <nav className="nav-list">
            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'dashboard' ? 'page' : undefined}
              onClick={() => handleNav('dashboard')}
            >
              <span className="nav-btn-left">
                <LayoutGrid size={16} strokeWidth={1.8} /> Overview
              </span>
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'incidents' ? 'page' : undefined}
              onClick={() => handleNav('incidents')}
            >
              <span className="nav-btn-left">
                <ShieldAlert size={16} strokeWidth={1.8} /> Incidents
              </span>
              {openCount > 0 && <span className="nav-badge tabular">{openCount}</span>}
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'alerts' ? 'page' : undefined}
              onClick={() => handleNav('alerts')}
            >
              <span className="nav-btn-left">
                <Bell size={16} strokeWidth={1.8} /> Detections
              </span>
              <span className="nav-count tabular">{alerts.length}</span>
            </button>
          </nav>
        </div>

        <div>
          <div className="sidebar-section-label">Configure</div>
          <nav className="nav-list">
            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'rules' ? 'page' : undefined}
              onClick={() => handleNav('rules')}
            >
              <span className="nav-btn-left">
                <Code2 size={16} strokeWidth={1.8} /> Rules
              </span>
              <span className="nav-count tabular">{rules.length}</span>
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'identities' ? 'page' : undefined}
              onClick={() => handleNav('identities')}
            >
              <span className="nav-btn-left">
                <Users size={16} strokeWidth={1.8} /> Identities
              </span>
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'ingest' ? 'page' : undefined}
              onClick={() => handleNav('ingest')}
            >
              <span className="nav-btn-left">
                <UploadCloud size={16} strokeWidth={1.8} /> Simulator
              </span>
            </button>
          </nav>
        </div>

        <div className="sidebar-footer">
          <button
            type="button"
            className="nav-btn"
            onClick={() => setSettingsOpen(true)}
            style={{ color: 'var(--text-secondary)' }}
          >
            <span className="nav-btn-left">
              <SlidersHorizontal size={15} strokeWidth={1.8} /> Appearance
            </span>
            <span className="nav-count" style={{ textTransform: 'capitalize' }}>
              {scheme}
            </span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        {error && (
          <div
            className="card"
            style={{
              marginBottom: 20,
              borderColor: 'color-mix(in srgb, var(--sev-critical) 35%, transparent)',
              color: 'var(--sev-critical)',
            }}
          >
            <strong>Connection Unavailable:</strong> {error}
          </div>
        )}

        {tab === 'dashboard' && (
          <DashboardPage
            summary={summary}
            incidents={incidents}
            onSelectIncident={openIncident}
            onNavigate={handleNav}
          />
        )}

        {tab === 'incidents' &&
          (selectedIncidentId !== null ? (
            <IncidentDetailPage
              incidentId={selectedIncidentId}
              onBack={() => setSelectedIncidentId(null)}
              onNotify={notify}
              onRefreshGlobal={() => void refreshAll()}
            />
          ) : (
            <IncidentsPage incidents={incidents} onSelectIncident={openIncident} />
          ))}

        {tab === 'alerts' && (
          <AlertsPage
            alerts={alerts}
            onSelectIncident={openIncident}
            onRefresh={() => void refreshAll()}
            onNotify={notify}
          />
        )}

        {tab === 'rules' && (
          <RulesPage
            rules={rules}
            focusedRuleId={focusedRuleId}
            onRefresh={() => void refreshAll()}
            onNotify={notify}
          />
        )}

        {tab === 'identities' && (
          <IdentitiesPage identities={identities} focusedIdentityKey={focusedIdentityKey} />
        )}

        {tab === 'ingest' && (
          <IngestPage
            onRefresh={() => void refreshAll()}
            onNotify={notify}
            onSelectIncident={openIncident}
          />
        )}
      </main>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        incidents={incidents}
        rules={rules}
        identities={identities}
        onNavigate={handleNav}
        onSelectIncident={openIncident}
        onSelectRule={(ruleId) => {
          setFocusedRuleId(ruleId);
          setSelectedIncidentId(null);
          setTab('rules');
        }}
        onSelectIdentity={(actorKey) => {
          setFocusedIdentityKey(actorKey);
          setSelectedIncidentId(null);
          setTab('identities');
        }}
        onSetScheme={handleSchemeSelect}
      />

      {/* Appearance Settings Sheet */}
      <dialog
        ref={settingsDialogRef}
        className="soc-dialog"
        style={{ maxWidth: 420 }}
        aria-labelledby="appearance-dialog-title"
        onClose={() => setSettingsOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div className="dialog-header">
          <h1 id="appearance-dialog-title">Appearance</h1>
          <form method="dialog">
            <button type="submit" className="btn btn-sm" aria-label="Close">
              <X size={14} /> Done
            </button>
          </form>
        </div>
        <div className="dialog-body">
          <p style={{ marginTop: 0, fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
            Choose how Turnstile appears, or match your macOS system appearance automatically.
          </p>
          <div className="segmented" role="group" aria-label="Color scheme" style={{ width: '100%' }}>
            <button
              type="button"
              className="segment-btn"
              style={{ flex: 1 }}
              aria-pressed={scheme === 'system'}
              onClick={() => handleSchemeSelect('system')}
            >
              System ({systemIsDark ? 'Dark' : 'Light'})
            </button>
            <button
              type="button"
              className="segment-btn"
              style={{ flex: 1 }}
              aria-pressed={scheme === 'light'}
              onClick={() => handleSchemeSelect('light')}
            >
              Light
            </button>
            <button
              type="button"
              className="segment-btn"
              style={{ flex: 1 }}
              aria-pressed={scheme === 'dark'}
              onClick={() => handleSchemeSelect('dark')}
            >
              Dark
            </button>
          </div>
        </div>
      </dialog>

      {toast && (
        <div role="status" aria-live="polite" className="toast">
          {toast}
        </div>
      )}
    </div>
  );
}
export default App;
