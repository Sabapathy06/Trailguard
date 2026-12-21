import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertEvent,
  AuthSession,
  DataOrigin,
  Incident,
  NavSection,
  StreamConnectionState,
  SystemStatus,
} from '../types/soc';
import { formatDisplayTimestamp } from '../utils/socAnalytics';

interface TopHeaderProps {
  activeSection: NavSection;
  systemStatus: SystemStatus;
  dataOrigin: DataOrigin;
  streamState?: StreamConnectionState;
  lastSuccessfulSync?: string | null;
  authSession?: AuthSession | null;
  authSupported?: boolean;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  alerts: AlertEvent[];
  incidents: Incident[];
  onOpenMenu: () => void;
  onNavigate: (section: NavSection) => void;
  onOpenAuth?: () => void;
  onOpenGuide?: () => void;
  onInspectAlert: (alertId: string) => void;
  onSelectIncident: (incidentId: string) => void;
  onSelectHost: (hostname: string) => void;
}

const SECTION_TITLES: Record<NavSection, string> = {
  dashboard: 'Dashboard',
  'threat-detection': 'Alerts',
  incidents: 'Incidents',
  'ai-investigation': 'AI Investigation',
  'response-queue': 'Response Queue',
  'log-management': 'Log Management',
  performance: 'Performance',
  'audit-trail': 'Audit Trail',
  settings: 'Settings',
};

export type SearchResultItem =
  | { kind: 'alert'; id: string; title: string; subtitle: string; severity: string }
  | { kind: 'incident'; id: string; title: string; subtitle: string; status: string }
  | { kind: 'host'; hostname: string; subtitle: string; count: number };

export function buildGlobalSearchResults(
  query: string,
  alerts: AlertEvent[],
  incidents: Incident[]
): {
  alerts: SearchResultItem[];
  incidents: SearchResultItem[];
  hosts: SearchResultItem[];
  flat: SearchResultItem[];
} {
  const q = query.trim().toLowerCase();
  if (!q) return { alerts: [], incidents: [], hosts: [], flat: [] };

  const matchedAlerts = alerts
    .filter((a) =>
      `${a.event_id} ${a.alert_id ?? ''} ${a.event_type} ${a.title} ${a.tag} ${a.host} ${a.source_tool} ${a.raw_reference}`
        .toLowerCase()
        .includes(q)
    )
    .slice(0, 4)
    .map(
      (a): SearchResultItem => ({
        kind: 'alert',
        id: a.event_id,
        title: a.title,
        subtitle: `${a.event_id} · ${a.host} · ${a.source_tool}`,
        severity: a.severity,
      })
    );

  const matchedIncidents = incidents
    .filter((inc) =>
      `${inc.incident_id} ${inc.id} ${inc.title} ${inc.primaryHost} ${inc.statusLabel} ${inc.tactics.join(' ')}`
        .toLowerCase()
        .includes(q)
    )
    .slice(0, 4)
    .map(
      (inc): SearchResultItem => ({
        kind: 'incident',
        id: inc.id,
        title: inc.shortTitle,
        subtitle: `${inc.id} · ${inc.primaryHost}`,
        status: inc.statusLabel,
      })
    );

  const hostMap = new Map<string, { sources: Set<string>; count: number }>();
  alerts.forEach((a) => {
    if (a.hasHost === false || a.host === 'Unattributed host' || a.host === 'Unavailable') {
      return;
    }
    const entry = hostMap.get(a.host) ?? { sources: new Set<string>(), count: 0 };
    entry.sources.add(a.sourceTool);
    entry.count += 1;
    hostMap.set(a.host, entry);
  });
  incidents.forEach((inc) => {
    if (inc.hasPrimaryHost !== false && inc.primaryHost !== 'Unavailable') {
      const entry = hostMap.get(inc.primaryHost) ?? { sources: new Set<string>(), count: 0 };
      entry.sources.add(inc.id);
      entry.count += 1;
      hostMap.set(inc.primaryHost, entry);
    }
    inc.signals.forEach((sig) => {
      if (!sig.host || sig.host === 'Unavailable') return;
      const sigEntry = hostMap.get(sig.host) ?? { sources: new Set<string>(), count: 0 };
      sigEntry.sources.add(sig.sourceTool);
      sigEntry.count += 1;
      hostMap.set(sig.host, sigEntry);
    });
  });

  const matchedHosts: SearchResultItem[] = Array.from(hostMap.entries())
    .filter(([hostname]) => hostname.toLowerCase().includes(q))
    .slice(0, 4)
    .map(([hostname, meta]) => ({
      kind: 'host',
      hostname,
      subtitle: Array.from(meta.sources).slice(0, 2).join(' · '),
      count: meta.count,
    }));

  const flat = [...matchedAlerts, ...matchedIncidents, ...matchedHosts];
  return {
    alerts: matchedAlerts,
    incidents: matchedIncidents,
    hosts: matchedHosts,
    flat,
  };
}

export const TopHeader: React.FC<TopHeaderProps> = ({
  activeSection,
  systemStatus,
  dataOrigin,
  streamState = 'disconnected',
  lastSuccessfulSync = null,
  authSession = null,
  authSupported = false,
  theme,
  onToggleTheme,
  alerts,
  incidents,
  onOpenMenu,
  onNavigate,
  onOpenAuth,
  onOpenGuide,
  onInspectAlert,
  onSelectIncident,
  onSelectHost,
}) => {
  const [notifOpen, setNotifOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const [headerViewport, setHeaderViewport] = useState<'mobile' | 'tablet' | 'desktop'>(() => {
    if (typeof window === 'undefined') return 'desktop';
    if (window.innerWidth < 640) return 'mobile';
    if (window.innerWidth < 1280) return 'tablet';
    return 'desktop';
  });

  const searchContainerRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const notifContainerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const syncViewportTier = () => {
      if (window.innerWidth < 640) {
        setHeaderViewport('mobile');
      } else if (window.innerWidth < 1280) {
        setHeaderViewport('tablet');
      } else {
        setHeaderViewport('desktop');
      }
    };
    syncViewportTier();
    window.addEventListener('resize', syncViewportTier);
    return () => window.removeEventListener('resize', syncViewportTier);
  }, []);

  const criticalAlerts = alerts.filter(
    (a) => a.severity === 'critical' || a.severity === 'high'
  );

  // Global Cmd+K / Ctrl+K shortcut to focus header search, Escape to close notifications
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
        setSearchFocused(true);
      } else if (e.key === 'Escape') {
        setNotifOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Close search dropdown and notification popover on outside click
  useEffect(() => {
    const onClickOutside = (e: MouseEvent) => {
      if (
        searchContainerRef.current &&
        !searchContainerRef.current.contains(e.target as Node)
      ) {
        setSearchFocused(false);
      }
      if (
        notifContainerRef.current &&
        !notifContainerRef.current.contains(e.target as Node)
      ) {
        setNotifOpen(false);
      }
    };
    document.addEventListener('mousedown', onClickOutside);
    return () => document.removeEventListener('mousedown', onClickOutside);
  }, []);

  // Build unified index of alerts, incidents, and hostnames
  const results = useMemo(
    () => buildGlobalSearchResults(query, alerts, incidents),
    [query, alerts, incidents]
  );

  const handleSelectResult = (item: SearchResultItem) => {
    setSearchFocused(false);
    setQuery('');
    if (item.kind === 'alert') {
      onInspectAlert(item.id);
    } else if (item.kind === 'incident') {
      onSelectIncident(item.id);
    } else {
      onSelectHost(item.hostname);
    }
  };

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      setSearchFocused(false);
      searchInputRef.current?.blur();
      return;
    }
    if (!results.flat.length) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % results.flat.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + results.flat.length) % results.flat.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const chosen = results.flat[activeIndex] ?? results.flat[0];
      if (chosen) handleSelectResult(chosen);
    }
  };

  const showDropdown = searchFocused && query.trim().length > 0;

  return (
    <header className="fixed top-0 left-0 lg:left-64 right-0 h-16 bg-surface-container-lowest/90 backdrop-blur-xl z-30 flex items-center justify-between gap-2 sm:gap-4 px-3 sm:px-6 border-b border-border-subtle">
      {/* Left: Menu + Breadcrumb */}
      <div className="flex items-center gap-3 min-w-0 shrink-0">
        <button
          type="button"
          onClick={onOpenMenu}
          className="lg:hidden p-1.5 rounded-lg bg-surface-card border border-border-subtle text-text-secondary hover:text-text-primary"
          aria-label="Open navigation menu"
        >
          <span className="material-symbols-outlined text-[20px]">menu</span>
        </button>

        <div className="hidden xl:flex items-center gap-2 font-mono text-[13px] text-text-muted whitespace-nowrap">
          <button
            type="button"
            onClick={() => onNavigate('dashboard')}
            className="text-text-secondary hover:text-text-primary transition-colors"
          >
            Workspace
          </button>
          <span className="text-text-muted">/</span>
          <span className="text-text-primary font-medium">{SECTION_TITLES[activeSection]}</span>
        </div>
      </div>

      {/* Center: Global Cross-Entity Search Bar */}
      <div ref={searchContainerRef} className="relative flex-1 max-w-xl min-w-0">
        <div className="relative flex items-center">
          <span className="material-symbols-outlined absolute left-3 text-text-muted text-[18px] pointer-events-none">
            search
          </span>
          <input
            ref={searchInputRef}
            type="text"
            role="combobox"
            aria-expanded={showDropdown}
            aria-label="Global SOC search across alerts, incidents, and hostnames"
            value={query}
            onFocus={() => setSearchFocused(true)}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
              setSearchFocused(true);
            }}
            onKeyDown={handleSearchKeyDown}
            placeholder={
              headerViewport === 'mobile'
                ? 'Search alerts, hosts...'
                : headerViewport === 'tablet'
                  ? 'Search alerts, incidents, hosts...'
                  : 'Search alerts, incidents, or hosts...'
            }
            className={`w-full pl-9 ${
              query ? 'pr-9' : 'pr-3 xl:pr-14'
            } py-2 rounded-lg bg-surface-card border border-border-subtle text-[13px] text-text-primary placeholder:text-text-muted focus:outline-none focus:border-primary transition-colors`}
          />
          {query ? (
            <button
              type="button"
              onClick={() => {
                setQuery('');
                searchInputRef.current?.focus();
              }}
              aria-label="Clear global search"
              className="absolute right-2.5 p-0.5 rounded text-text-muted hover:text-text-primary"
            >
              <span className="material-symbols-outlined text-[16px]">close</span>
            </button>
          ) : (
            <kbd className="hidden xl:inline-flex items-center px-1.5 py-0.5 rounded bg-surface-container-low border border-border-subtle font-mono text-[10px] text-text-muted absolute right-2.5 pointer-events-none">
              ⌘K
            </kbd>
          )}
        </div>

        {/* Global Search Results Popover */}
        {showDropdown && (
          <div className="absolute left-0 right-0 mt-2 rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden z-50 max-h-[70vh] overflow-y-auto">
            {results.flat.length === 0 ? (
              <div className="p-5 text-center flex flex-col items-center gap-1.5">
                <span className="material-symbols-outlined text-[24px] text-text-muted">
                  manage_search
                </span>
                <p className="text-[13px] text-text-primary font-medium">
                  No matches for &ldquo;{query}&rdquo;
                </p>
                <p className="font-mono text-[11px] text-text-muted">
                  Search for an alert, incident, or host from backend telemetry
                </p>
              </div>
            ) : (
              <div className="p-2 flex flex-col gap-2">
                {results.alerts.length > 0 && (
                  <div className="flex flex-col gap-1">
                    <div className="px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-text-muted">
                      Active Alerts ({results.alerts.length})
                    </div>
                    {results.alerts.map((item) => {
                      const idx = results.flat.indexOf(item);
                      const isActive = idx === activeIndex;
                      if (item.kind !== 'alert') return null;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => handleSelectResult(item)}
                          onMouseEnter={() => setActiveIndex(idx)}
                          className={`w-full px-3 py-2 rounded-lg text-left flex items-center justify-between gap-2 transition-colors ${
                            isActive ? 'bg-surface-hover' : 'hover:bg-surface-container-low'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <span className="material-symbols-outlined text-[18px] text-primary shrink-0">
                              security
                            </span>
                            <div className="flex flex-col min-w-0">
                              <span className="text-[12px] font-semibold text-text-primary truncate">
                                {item.title}
                              </span>
                              <span className="font-mono text-[10px] text-text-muted truncate">
                                {item.subtitle}
                              </span>
                            </div>
                          </div>
                          <span
                            className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-semibold uppercase shrink-0 ${
                              item.severity === 'critical'
                                ? 'bg-severity-critical/15 text-severity-critical'
                                : item.severity === 'high'
                                  ? 'bg-severity-high/15 text-severity-high'
                                  : 'bg-surface-container text-text-secondary'
                            }`}
                          >
                            {item.severity}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}

                {results.incidents.length > 0 && (
                  <div className="flex flex-col gap-1">
                    <div className="px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-text-muted">
                      Incident Dossiers ({results.incidents.length})
                    </div>
                    {results.incidents.map((item) => {
                      const idx = results.flat.indexOf(item);
                      const isActive = idx === activeIndex;
                      if (item.kind !== 'incident') return null;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => handleSelectResult(item)}
                          onMouseEnter={() => setActiveIndex(idx)}
                          className={`w-full px-3 py-2 rounded-lg text-left flex items-center justify-between gap-2 transition-colors ${
                            isActive ? 'bg-surface-hover' : 'hover:bg-surface-container-low'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <span className="material-symbols-outlined text-[18px] text-severity-high shrink-0">
                              notifications_active
                            </span>
                            <div className="flex flex-col min-w-0">
                              <span className="text-[12px] font-semibold text-text-primary truncate">
                                {item.title}
                              </span>
                              <span className="font-mono text-[10px] text-text-muted truncate">
                                {item.subtitle}
                              </span>
                            </div>
                          </div>
                          <span className="px-1.5 py-0.5 rounded bg-surface-container font-mono text-[10px] text-text-secondary shrink-0">
                            {item.status}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}

                {results.hosts.length > 0 && (
                  <div className="flex flex-col gap-1">
                    <div className="px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-text-muted">
                      Hostnames ({results.hosts.length})
                    </div>
                    {results.hosts.map((item) => {
                      const idx = results.flat.indexOf(item);
                      const isActive = idx === activeIndex;
                      if (item.kind !== 'host') return null;
                      return (
                        <button
                          key={item.hostname}
                          type="button"
                          onClick={() => handleSelectResult(item)}
                          onMouseEnter={() => setActiveIndex(idx)}
                          className={`w-full px-3 py-2 rounded-lg text-left flex items-center justify-between gap-2 transition-colors ${
                            isActive ? 'bg-surface-hover' : 'hover:bg-surface-container-low'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <span className="material-symbols-outlined text-[18px] text-secondary shrink-0">
                              dns
                            </span>
                            <div className="flex flex-col min-w-0">
                              <span className="font-mono text-[12px] font-semibold text-text-primary truncate">
                                {item.hostname}
                              </span>
                              <span className="font-mono text-[10px] text-text-muted truncate">
                                {item.subtitle}
                              </span>
                            </div>
                          </div>
                          <span className="font-mono text-[10px] text-primary shrink-0">
                            {item.count} events →
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right: Theme Switcher, Pipeline Status, Notifications, Profile */}
      <div ref={notifContainerRef} className="flex items-center gap-1.5 sm:gap-3 shrink-0 relative">
        {onOpenGuide && (
          <button
            type="button"
            onClick={onOpenGuide}
            aria-label="Open getting started guide"
            title="Getting started guide"
            className="hidden sm:flex items-center justify-center p-2 rounded-lg text-text-secondary hover:text-text-primary hover:bg-surface-hover transition-colors shrink-0"
          >
            <span className="material-symbols-outlined text-[20px]">help</span>
          </button>
        )}

        <button
          type="button"
          onClick={onToggleTheme}
          aria-pressed={theme === 'light'}
          aria-label={
            theme === 'dark'
              ? 'Switch to high-contrast light mode'
              : 'Switch to dark mode'
          }
          title={
            theme === 'dark'
              ? 'Switch to light mode'
              : 'Switch to dark mode'
          }
          className="flex items-center gap-1.5 px-2.5 py-2 rounded-lg bg-surface-card border border-border-subtle text-text-secondary hover:text-text-primary hover:bg-surface-hover transition-colors whitespace-nowrap shrink-0"
        >
          <span className="material-symbols-outlined text-[18px] text-primary">
            {theme === 'dark' ? 'light_mode' : 'dark_mode'}
          </span>
          <span className="hidden xl:inline text-[12px] font-medium">
            {theme === 'dark' ? 'Light' : 'Dark'}
          </span>
        </button>

        {(() => {
          const backendUp = systemStatus.connectionState === 'connected' && dataOrigin === 'backend';
          const effectiveStream: StreamConnectionState = backendUp ? streamState : 'disconnected';
          const statusLabel =
            effectiveStream === 'connected'
              ? 'SSE Live'
              : effectiveStream === 'reconnecting'
                ? 'Reconnecting'
                : effectiveStream === 'forbidden'
                  ? 'Access denied'
                  : effectiveStream === 'polling'
                    ? 'Polling fallback'
                    : 'Disconnected';
          const badgeClass =
            effectiveStream === 'connected'
              ? 'bg-status-operational/10 text-status-operational'
              : effectiveStream === 'reconnecting'
                ? 'bg-severity-high/10 text-severity-high'
                : effectiveStream === 'forbidden'
                  ? 'bg-severity-critical/10 text-severity-critical'
                  : effectiveStream === 'polling'
                    ? 'bg-primary/10 text-primary'
                    : 'bg-severity-medium/10 text-severity-medium';
          const dotClass =
            effectiveStream === 'connected'
              ? 'bg-status-operational animate-pulse'
              : effectiveStream === 'reconnecting'
                ? 'bg-severity-high animate-pulse'
                : effectiveStream === 'forbidden'
                  ? 'bg-severity-critical'
                  : effectiveStream === 'polling'
                    ? 'bg-primary'
                    : 'bg-severity-medium';
          const syncText = lastSuccessfulSync
            ? `Last sync: ${formatDisplayTimestamp(lastSuccessfulSync)}`
            : 'No successful sync yet';
          return (
            <button
              type="button"
              onClick={() => onNavigate('performance')}
              aria-label={`Connection status: ${statusLabel}. ${syncText}`}
              title={`${systemStatus.message} · ${syncText}`}
              className={`hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded-full transition-opacity hover:opacity-90 ${badgeClass}`}
            >
              <span className={`h-2 w-2 rounded-full inline-block ${dotClass}`} />
              <span className="font-mono text-[11px] font-medium whitespace-nowrap">
                {statusLabel}
              </span>
            </button>
          );
        })()}

        <button
          type="button"
          aria-label="Notifications"
          onClick={() => setNotifOpen((prev) => !prev)}
          className="relative p-1.5 text-text-secondary hover:text-text-primary transition-colors flex items-center justify-center rounded-lg hover:bg-surface-card"
        >
          <span className="material-symbols-outlined text-[20px]">notifications</span>
          {criticalAlerts.length > 0 && (
            <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-severity-critical" />
          )}
        </button>

        {notifOpen && (
          <div className="absolute right-0 top-12 w-80 sm:w-96 rounded-xl bg-surface-card border border-border-active shadow-2xl p-3 z-50">
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-border-subtle">
              <div className="flex flex-col">
                <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-text-primary">
                  Priority Signal Feed ({criticalAlerts.length})
                </span>
                {dataOrigin !== 'backend' && (
                  <span className="font-mono text-[9px] text-severity-medium uppercase">
                    Backend Disconnected
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  setNotifOpen(false);
                  onNavigate('threat-detection');
                }}
                className="font-mono text-[11px] text-primary hover:underline"
              >
                Open Stream
              </button>
            </div>
            <div className="flex flex-col gap-1.5 max-h-72 overflow-y-auto">
              {criticalAlerts.length === 0 ? (
                <div className="py-5 px-3 text-center rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
                  {dataOrigin === 'backend'
                    ? 'No critical or high-severity priority signals right now.'
                    : 'No live signals loaded while backend is disconnected.'}
                </div>
              ) : (
                criticalAlerts.slice(0, 4).map((item) => (
                  <button
                    key={item.event_id}
                    type="button"
                    onClick={() => {
                      setNotifOpen(false);
                      onInspectAlert(item.event_id);
                    }}
                    className="p-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover text-left transition-colors flex flex-col gap-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-primary">
                        {item.alert_id ?? item.event_id}
                      </span>
                      <span
                        className={`font-mono text-[10px] font-semibold uppercase ${
                          item.severity === 'critical'
                            ? 'text-severity-critical'
                            : 'text-severity-high'
                        }`}
                      >
                        {item.severity}
                      </span>
                    </div>
                    <span className="text-[12px] font-medium text-text-primary truncate">
                      {item.title}
                    </span>
                    <span className="font-mono text-[10px] text-text-muted truncate">
                      {item.host} · {item.relativeTime}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        )}

        {onOpenAuth && (authSupported || authSession) && (
          <button
            type="button"
            onClick={onOpenAuth}
            aria-label={authSession ? `Signed in as ${authSession.user.username}` : 'Sign in'}
            className={`flex items-center gap-1.5 px-2.5 py-2 rounded-lg border text-[12px] font-medium transition-colors whitespace-nowrap shrink-0 ${
              authSession
                ? 'bg-status-operational/10 border-status-operational/30 text-status-operational'
                : 'bg-surface-card border-border-subtle text-text-primary hover:bg-surface-hover'
            }`}
          >
            <span className="material-symbols-outlined text-[17px]">
              {authSession ? 'verified_user' : 'login'}
            </span>
            <span className="hidden sm:inline">
              {authSession ? `${authSession.user.username} (${authSession.user.role})` : 'Sign in'}
            </span>
          </button>
        )}
      </div>
    </header>
  );
};
