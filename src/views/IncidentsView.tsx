import React, { useMemo, useState } from 'react';
import { DataOrigin, Incident, IncidentStatus, Severity, SystemStatus } from '../types/soc';
import { formatDatabaseLabel } from '../utils/socAnalytics';

interface IncidentsViewProps {
  incidents: Incident[];
  selectedIncidentId: string;
  systemStatus: SystemStatus;
  dataOrigin: DataOrigin;
  isLoading?: boolean;
  apiError?: string | null;
  onSelectIncident: (id: string) => void;
  onCreateIncident: (payload: {
    shortTitle: string;
    primaryHost: string;
    severity: Severity;
    tactic: string;
    description?: string;
  }) => void;
  onUpdateIncidentStatus: (id: string, status: IncidentStatus) => void;
  onAddNote?: (incidentId: string, content: string) => Promise<void> | void;
  onDispatchPlaybook: (incident: Incident) => void;
  onQueueIsolation: (incident: Incident) => void;
  onInspectInAi: (alertId: string) => void;
  onRefreshIncidents: () => void;
  authSupported?: boolean;
  canMutateBackend?: boolean;
  onOpenAuth?: () => void;
  onToast: (message: string, tone?: 'primary' | 'warning' | 'critical' | 'info') => void;
}

const HOT_VECTORS = ['#Ransomware', '#CredentialAccess', '#LateralMovement', '#C2Beacon'];

export const IncidentsView: React.FC<IncidentsViewProps> = ({
  incidents,
  selectedIncidentId,
  systemStatus,
  dataOrigin,
  isLoading = false,
  apiError = null,
  onSelectIncident,
  onCreateIncident,
  onUpdateIncidentStatus,
  onAddNote,
  onDispatchPlaybook,
  onQueueIsolation,
  onInspectInAi,
  onRefreshIncidents,
  authSupported = false,
  canMutateBackend = false,
  onOpenAuth,
  onToast,
}) => {
  const [statusFilter, setStatusFilter] = useState<'all' | IncidentStatus>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [assigneeFilter, setAssigneeFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeVector, setActiveVector] = useState<string | null>(null);
  const [showRawJsonModal, setShowRawJsonModal] = useState(false);
  const [showCreateModal, setShowCreateModal] = useState(false);

  const [newTitle, setNewTitle] = useState('');
  const [newHost, setNewHost] = useState('');
  const [newSeverity, setNewSeverity] = useState<Severity>('high');
  const [newTactic, setNewTactic] = useState('TA0006 Credential Access');
  const [newDescription, setNewDescription] = useState('');
  const [noteDraft, setNoteDraft] = useState('');
  const [postingNote, setPostingNote] = useState(false);

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (statusFilter !== 'all' && inc.status !== statusFilter) return false;
      if (severityFilter !== 'all' && inc.severity !== severityFilter) return false;
      if (assigneeFilter !== 'all' && inc.assigneeType !== assigneeFilter) return false;
      if (activeVector && !inc.vectors.includes(activeVector)) return false;
      if (q) {
        const hay = `${inc.incident_id} ${inc.id} ${inc.title} ${inc.description} ${inc.primaryHost} ${inc.tactics.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [incidents, statusFilter, severityFilter, assigneeFilter, activeVector, searchQuery]);

  const activeIncident =
    incidents.find((i) => i.id === selectedIncidentId) ??
    filteredIncidents[0] ??
    incidents[0];

  const handleExportEvidence = () => {
    if (!activeIncident) return;
    const payload = JSON.stringify(activeIncident, null, 2);
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `TG-${activeIncident.id}-evidence.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    onToast(`Evidence package TG-${activeIncident.id}.json exported.`, 'primary');
  };

  const handleCreateSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    onCreateIncident({
      shortTitle: newTitle.trim(),
      primaryHost: newHost.trim(),
      severity: newSeverity,
      tactic: newTactic,
      description: newDescription.trim() || undefined,
    });
    setNewTitle('');
    setNewDescription('');
    setShowCreateModal(false);
  };

  const isBackendConnected = systemStatus.connectionState === 'connected';
  const isReadOnlyBackend = !canMutateBackend;
  const isAuthError = Boolean(
    apiError && /\b401\b|auth_required|invalid_token|unauthorized/i.test(apiError)
  );

  const counts = {
    all: incidents.length,
    open: incidents.filter((i) => i.status === 'open').length,
    investigating: incidents.filter((i) => i.status === 'investigating').length,
    pending: incidents.filter((i) => i.status === 'pending').length,
    resolved: incidents.filter((i) => i.status === 'resolved').length,
  };

  return (
    <div className="flex flex-col w-full px-6 pb-8 max-w-[1720px] mx-auto">
      {/* Top Subheader */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3 pt-5 pb-5">
        <div className="flex flex-col">
          <div className="flex items-center gap-1.5">
            <span className="inline-block w-2 h-2 rounded-full bg-primary shadow-[0_0_8px_rgba(70,239,207,0.6)]" />
            <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-wider">
              SECURITY OPERATIONS CENTER &nbsp;/&nbsp; INCIDENT RESPONSE
            </span>
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            Incident Management & Triage
          </h1>
          <p className="text-[14px] leading-[20px] text-text-secondary mt-1 max-w-3xl">
            Correlated security events prioritized by severity, investigation progress, and asset criticality.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface-card border border-border-subtle">
            <span
              className={`w-2 h-2 rounded-full ${
                dataOrigin === 'backend' && isBackendConnected
                  ? 'bg-status-operational'
                  : 'bg-severity-medium'
              }`}
            />
            <span className="font-mono text-[11px] text-text-secondary">
              {dataOrigin === 'backend' && isBackendConnected
                ? !authSupported
                  ? 'Live FastAPI Incidents (Read-Only API)'
                  : canMutateBackend
                    ? 'Live FastAPI Incidents (Authenticated)'
                    : 'Live FastAPI Incidents (Sign In to Mutate)'
                : 'Disconnected · No Live Incidents'}
            </span>
          </div>
          <button
            type="button"
            disabled={!isBackendConnected || (isReadOnlyBackend && !authSupported)}
            title={
              isReadOnlyBackend
                ? authSupported
                  ? 'Sign in with an Analyst or Admin session to create live incidents.'
                  : 'Unavailable: connected backend does not expose /api/auth or incident creation endpoints.'
                : isBackendConnected
                  ? 'Create a persistent FastAPI incident dossier'
                  : 'Connect the backend to create a persistent incident'
            }
            onClick={() => {
              if (!isBackendConnected) {
                return;
              }
              if (isReadOnlyBackend) {
                if (authSupported) onOpenAuth?.();
              } else {
                setShowCreateModal(true);
              }
            }}
            className={`flex items-center gap-1.5 px-3 py-2 text-[12px] font-semibold rounded-lg transition-all whitespace-nowrap ${
              isReadOnlyBackend && !authSupported
                ? 'bg-surface-container text-text-muted border border-border-subtle opacity-60 cursor-not-allowed'
                : isReadOnlyBackend
                  ? 'bg-surface-container text-primary border border-primary/40 hover:bg-surface-hover'
                  : 'bg-primary text-on-primary shadow-[0_0_12px_rgba(70,239,207,0.2)] hover:bg-secondary'
            }`}
          >
            <span className="material-symbols-outlined text-[18px]">
              {isReadOnlyBackend ? (authSupported ? 'login' : 'lock') : 'add_moderator'}
            </span>
            <span>
              {isReadOnlyBackend
                ? authSupported
                  ? 'Sign In to Create Incident'
                  : 'Read-Only Backend'
                : isBackendConnected
                  ? 'Create Live Incident'
                  : 'Create Manual Incident'}
            </span>
          </button>
        </div>
      </div>

      {/* Backend Disconnected / Error Notice */}
      {isBackendConnected && apiError ? (
        <div
          role="alert"
          className="mb-4 p-3 rounded-lg bg-severity-critical/10 border border-severity-critical/30 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
        >
          <div className="flex items-center gap-2 min-w-0">
            <span className="material-symbols-outlined text-severity-critical text-[18px] shrink-0">
              error
            </span>
            <span className="font-mono text-[11px] text-severity-critical truncate">
              Live /api/incidents request failed: {apiError}
            </span>
          </div>
          <div className="flex items-center gap-2 self-start sm:self-auto shrink-0">
            {isAuthError && authSupported && onOpenAuth && (
              <button
                type="button"
                onClick={onOpenAuth}
                className="flex items-center gap-1 px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
              >
                <span className="material-symbols-outlined text-[14px]">login</span>
                <span>Sign In</span>
              </button>
            )}
            <button
              type="button"
              onClick={onRefreshIncidents}
              className="flex items-center gap-1 px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
            >
              <span className="material-symbols-outlined text-[14px]">refresh</span>
              <span>Retry</span>
            </button>
          </div>
        </div>
      ) : !isBackendConnected ? (
        <div className="mb-4 p-3 rounded-lg bg-surface-card border border-severity-medium/25 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <span className="material-symbols-outlined text-severity-medium text-[18px] shrink-0">
              cloud_off
            </span>
            <span className="font-mono text-[11px] text-severity-medium truncate">
              {apiError
                ? `Backend disconnected (${apiError}). No live incidents are displayed.`
                : 'FastAPI backend disconnected — no live incident records are displayed.'}
            </span>
          </div>
          <div className="flex items-center gap-2 self-start sm:self-auto shrink-0">
            {isAuthError && authSupported && onOpenAuth && (
              <button
                type="button"
                onClick={onOpenAuth}
                className="flex items-center gap-1 px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
              >
                <span className="material-symbols-outlined text-[14px]">login</span>
                <span>Sign In</span>
              </button>
            )}
            <button
              type="button"
              onClick={onRefreshIncidents}
              className="flex items-center gap-1 px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
            >
              <span className="material-symbols-outlined text-[14px]">refresh</span>
              <span>Retry</span>
            </button>
          </div>
        </div>
      ) : null}

      {/* Filter Control Strip */}
      <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3 p-3 bg-surface-card border border-border-subtle/70 rounded-lg mb-5">
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1 lg:pb-0">
          {[
            { id: 'all' as const, label: 'All', count: counts.all },
            { id: 'open' as const, label: 'Open', count: counts.open, liveDot: true },
            { id: 'investigating' as const, label: 'Under Investigation', count: counts.investigating },
            { id: 'pending' as const, label: 'Pending Review', count: counts.pending },
            { id: 'resolved' as const, label: 'Resolved', count: counts.resolved },
          ].map((btn) => {
            const active = statusFilter === btn.id;
            return (
              <button
                key={btn.id}
                type="button"
                onClick={() => setStatusFilter(btn.id)}
                className={`px-3 py-1.5 rounded-lg font-mono text-[11px] flex items-center gap-1.5 whitespace-nowrap transition-all ${
                  active
                    ? 'bg-surface-hover text-primary font-semibold shadow-[inset_0_0_0_1px_rgba(70,239,207,0.3)]'
                    : 'bg-surface-container-low text-text-secondary hover:text-text-primary'
                }`}
              >
                {btn.liveDot && (
                  <span className="w-1.5 h-1.5 rounded-full bg-primary animate-pulse" />
                )}
                <span>{btn.label}</span>
                <span
                  className={`px-1.5 py-0.5 rounded font-mono text-[10px] ${
                    active ? 'bg-primary/20 text-primary' : 'bg-surface-variant text-text-muted'
                  }`}
                >
                  {btn.count}
                </span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="relative">
            <select
              aria-label="Filter incidents by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as 'all' | Severity)}
              className="appearance-none bg-surface-container-low hover:bg-surface-hover text-text-primary text-[12px] pl-3 pr-8 py-1.5 rounded-lg cursor-pointer focus:outline-none focus:ring-1 focus:ring-primary transition-all"
            >
              <option value="all">Severity: All Levels</option>
              <option value="critical">Critical P1</option>
              <option value="high">High P2</option>
              <option value="medium">Medium P3</option>
              <option value="low">Low P4</option>
            </select>
            <span className="material-symbols-outlined absolute right-2 top-1/2 -translate-y-1/2 text-text-muted text-[16px] pointer-events-none">
              expand_more
            </span>
          </div>

          <div className="relative">
            <select
              aria-label="Filter incidents by assignee"
              value={assigneeFilter}
              onChange={(e) => setAssigneeFilter(e.target.value)}
              className="appearance-none bg-surface-container-low hover:bg-surface-hover text-text-primary text-[12px] pl-3 pr-8 py-1.5 rounded-lg cursor-pointer focus:outline-none focus:ring-1 focus:ring-primary transition-all"
            >
              <option value="all">Assignee: Any / All</option>
              <option value="sa">Assigned: SA (Tier 1)</option>
              <option value="unassigned">Unassigned / Unavailable</option>
              <option value="mk">M. Kova (SecOps)</option>
              <option value="automation">Automated SOAR Bot</option>
            </select>
            <span className="material-symbols-outlined absolute right-2 top-1/2 -translate-y-1/2 text-text-muted text-[16px] pointer-events-none">
              expand_more
            </span>
          </div>

          <button
            type="button"
            aria-label="Refresh incidents"
            onClick={onRefreshIncidents}
            className="p-1.5 rounded-lg bg-surface-container-low hover:bg-surface-hover text-text-secondary hover:text-text-primary transition-colors flex items-center justify-center"
          >
            <span className="material-symbols-outlined text-[18px]">sync</span>
          </button>
        </div>
      </div>

      {/* Incident Workspace Split Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* LEFT PANEL: Incident Master List (5 cols) */}
        <section aria-label="Incident Triage Stream" className="lg:col-span-5 flex flex-col gap-3">
          <div className="flex flex-col gap-2 p-3 bg-surface-card border border-border-subtle/70 rounded-lg">
            <div className="relative w-full">
              <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-text-muted text-[18px]">
                search
              </span>
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search by Incident ID, Host, CVE or IOC..."
                className="w-full bg-surface-container-low pl-10 pr-3 py-2 rounded-lg text-[12px] text-text-primary placeholder:text-text-muted focus:outline-none focus:ring-1 focus:ring-primary transition-all"
              />
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="font-mono text-[10px] font-semibold text-text-muted uppercase mr-1">
                Hot Vectors:
              </span>
              {HOT_VECTORS.map((vec) => {
                const isActive = activeVector === vec;
                return (
                  <button
                    key={vec}
                    type="button"
                    onClick={() => setActiveVector(isActive ? null : vec)}
                    className={`px-2 py-0.5 rounded font-mono text-[10px] transition-colors ${
                      isActive
                        ? 'bg-primary/20 text-primary font-semibold'
                        : 'bg-surface-container-low text-text-secondary hover:text-text-primary hover:bg-surface-hover'
                    }`}
                  >
                    {vec}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-col gap-2">
            {isLoading ? (
              [0, 1, 2].map((idx) => (
                <div
                  key={idx}
                  aria-busy="true"
                  aria-label="Loading incident dossiers"
                  className="h-36 rounded-lg bg-surface-card border border-border-subtle/70 p-3.5 animate-pulse flex flex-col justify-between"
                >
                  <div className="h-4 w-32 rounded bg-surface-container-high" />
                  <div className="h-5 w-3/4 rounded bg-surface-container-high" />
                  <div className="h-3 w-full rounded bg-surface-container-low" />
                </div>
              ))
            ) : incidents.length === 0 ? (
              <div className="p-8 rounded-lg bg-surface-card border border-border-subtle/70 text-center flex flex-col items-center gap-2">
                <span
                  className={`material-symbols-outlined text-[30px] ${
                    isBackendConnected && apiError ? 'text-severity-critical' : 'text-text-muted'
                  }`}
                >
                  {isBackendConnected && apiError ? 'cloud_off' : 'verified_user'}
                </span>
                <p className="text-[13px] font-medium text-text-primary">
                  {isBackendConnected && apiError
                    ? 'Unable to load backend incidents'
                    : 'No security incidents reported'}
                </p>
                <p className="text-[12px] text-text-muted">
                  {isBackendConnected && apiError
                    ? apiError
                    : isBackendConnected
                      ? 'GET /api/incidents returned 0 incident dossiers.'
                      : 'The active incident queue returned 0 dossiers.'}
                </p>
                <div className="flex items-center gap-2 mt-1">
                  <button
                    type="button"
                    onClick={onRefreshIncidents}
                    className="px-3 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary"
                  >
                    Retry Sync
                  </button>
                  {!isReadOnlyBackend && (
                    <button
                      type="button"
                      onClick={() => setShowCreateModal(true)}
                      className="px-3 py-1 rounded bg-surface-container text-text-primary font-mono text-[11px] hover:bg-surface-hover"
                    >
                      Create Manual Incident
                    </button>
                  )}
                </div>
              </div>
            ) : filteredIncidents.length === 0 ? (
              <div className="p-8 rounded-lg bg-surface-card text-center flex flex-col items-center gap-2">
                <span className="material-symbols-outlined text-[28px] text-text-muted">
                  inbox
                </span>
                <p className="text-[13px] text-text-secondary">
                  No incidents match this filter combination.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setStatusFilter('all');
                    setSeverityFilter('all');
                    setAssigneeFilter('all');
                    setActiveVector(null);
                    setSearchQuery('');
                  }}
                  className="font-mono text-[11px] text-primary hover:underline"
                >
                  Clear filters
                </button>
              </div>
            ) : (
              filteredIncidents.map((inc) => {
                const isSelected = activeIncident?.id === inc.id;
                const priorityClass =
                  inc.severity === 'critical'
                    ? 'bg-severity-critical/15 text-severity-critical'
                    : inc.severity === 'high'
                      ? 'bg-severity-high/15 text-severity-high'
                      : inc.severity === 'medium'
                        ? 'bg-severity-medium/15 text-severity-medium'
                        : 'bg-severity-low/15 text-severity-low';
                const statusBadgeClass =
                  inc.status === 'investigating'
                    ? 'bg-primary/15 text-primary'
                    : inc.status === 'resolved'
                      ? 'bg-severity-low/15 text-severity-low'
                      : inc.status === 'pending'
                        ? 'bg-secondary/15 text-secondary'
                        : 'bg-surface-container-high text-text-secondary';

                return (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => onSelectIncident(inc.id)}
                    className={`text-left rounded-lg p-3.5 relative overflow-hidden transition-all duration-150 border ${
                      isSelected
                        ? 'bg-gradient-to-r from-severity-critical/5 via-surface-card to-surface-card shadow-[inset_3px_0_0_0_var(--tg-severity-critical),0_4px_16px_rgba(0,0,0,0.14)] border-border-active'
                        : inc.status === 'resolved'
                          ? 'bg-surface-card border-border-subtle/70 opacity-85 hover:opacity-100 hover:bg-surface-hover shadow-[inset_2px_0_0_0_var(--tg-severity-low)]'
                          : 'bg-surface-card border-border-subtle/70 hover:bg-surface-hover shadow-[inset_2px_0_0_0_var(--tg-severity-high)]'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2 mb-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span
                          className={`px-1.5 py-0.5 rounded font-mono text-[11px] uppercase font-semibold ${priorityClass}`}
                        >
                          {inc.priority}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded font-mono text-[11px] uppercase flex items-center gap-1 ${statusBadgeClass}`}
                        >
                          {inc.status === 'investigating' && (
                            <span className="w-1.5 h-1.5 rounded-full bg-primary animate-pulse" />
                          )}
                          {inc.statusLabel}
                        </span>
                      </div>
                      <span
                        className={`font-mono text-[11px] flex items-center gap-1 shrink-0 ${
                          inc.slaCountdown ? 'text-severity-critical font-semibold' : 'text-text-muted'
                        }`}
                      >
                        {inc.slaCountdown && (
                          <span className="material-symbols-outlined text-[14px]">timer</span>
                        )}
                        {inc.timeLabel}
                      </span>
                    </div>

                    <h2 className="text-[15px] leading-snug font-semibold text-text-primary tracking-tight mt-1">
                      {inc.title}
                    </h2>
                    <p className="text-[12px] text-text-secondary line-clamp-2 mt-1">
                      {inc.description}
                    </p>
                    <div className="mt-1 font-mono text-[10px] text-text-muted tabular-nums">
                      {inc.incident_id} · {inc.timestamp}
                    </div>

                    <div className="flex items-center gap-2 mt-2 text-text-secondary font-mono text-[11px] flex-wrap">
                      <div className="flex items-center gap-1 text-text-primary font-medium">
                        <span className="material-symbols-outlined text-severity-high text-[15px]">
                          dns
                        </span>
                        <span>
                          {inc.hasPrimaryHost === false ? 'Host: Unavailable' : inc.primaryHost}
                        </span>
                        {inc.tierBadge && (
                          <span className="px-1 py-0.5 rounded bg-tertiary-container/20 text-tertiary font-mono text-[10px]">
                            {inc.tierBadge}
                          </span>
                        )}
                      </div>
                      <span className="text-text-muted">·</span>
                      <div className="flex items-center gap-1">
                        <span className="material-symbols-outlined text-[15px] text-text-muted">
                          hub
                        </span>
                        <span>{inc.signalSummary}</span>
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2 mt-3 pt-2 border-t border-border-subtle/50 text-[12px]">
                      <div className="flex items-center gap-1.5">
                        <div
                          className={`w-5 h-5 rounded-full flex items-center justify-center font-mono text-[10px] font-bold ${
                            inc.assigneeType === 'sa'
                              ? 'bg-primary text-on-primary'
                              : inc.assigneeType === 'mk'
                                ? 'bg-secondary text-on-secondary'
                                : 'bg-surface-container-high text-text-muted'
                          }`}
                        >
                          {inc.assigneeInitials}
                        </div>
                        <span className="text-text-secondary text-[11px]">
                          {inc.hasAssignee === false || inc.assignee === 'Unavailable' ? (
                            'Assignee: Unavailable (not provided by API)'
                          ) : inc.assignee === 'Unassigned' ? (
                            'Unassigned · Awaiting triage'
                          ) : (
                            <>
                              Assigned to{' '}
                              <strong className="text-text-primary font-medium">
                                {inc.assignee}
                              </strong>
                            </>
                          )}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-text-muted">
                        {inc.footerRight}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {/* RIGHT PANEL: Incident Detail & Investigation Dossier (7 cols) */}
        {isLoading ? (
          <section
            aria-busy="true"
            aria-label="Loading incident investigation dossier"
            className="lg:col-span-7 rounded-lg bg-surface-card border border-border-subtle/70 p-5 animate-pulse flex flex-col gap-4"
          >
            <div className="h-6 w-56 rounded bg-surface-container-high" />
            <div className="h-24 w-full rounded bg-surface-container-low" />
            <div className="h-44 w-full rounded bg-surface-container-low" />
          </section>
        ) : activeIncident && (
          <section
            aria-label="Incident Investigation Dossier"
            className="lg:col-span-7 flex flex-col gap-3"
          >
            <div className="flex flex-col bg-surface-card border border-border-subtle/70 rounded-lg overflow-hidden shadow-sm">
              {/* Dossier Header Section */}
              <div className="p-5 bg-surface-hover/50 border-b border-border-subtle flex flex-col gap-4">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div className="flex flex-col">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono text-[13px] text-primary font-bold">
                        {activeIncident.incident_id || activeIncident.id}
                      </span>
                      <span className="font-mono text-[11px] text-text-muted tabular-nums">
                        Opened: {activeIncident.timestamp}
                      </span>
                      {activeIncident.updatedAt && (
                        <span className="font-mono text-[11px] text-text-muted tabular-nums">
                          · Updated: {activeIncident.updatedAt}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2 flex-wrap mt-1.5">
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold uppercase ${
                          activeIncident.severity === 'critical'
                            ? 'bg-severity-critical/15 text-severity-critical border border-severity-critical/30'
                            : activeIncident.severity === 'high'
                              ? 'bg-severity-high/15 text-severity-high border border-severity-high/30'
                              : activeIncident.severity === 'medium'
                                ? 'bg-severity-medium/15 text-severity-medium border border-severity-medium/30'
                                : 'bg-severity-low/15 text-severity-low border border-severity-low/30'
                        }`}
                      >
                        Severity: {activeIncident.severity.toUpperCase()}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-surface-container font-mono text-[10px] font-semibold uppercase text-text-primary border border-border-subtle">
                        Incident Status: {activeIncident.statusLabel}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-surface-container-low font-mono text-[10px] text-text-secondary border border-border-subtle">
                        Investigation:{' '}
                        {activeIncident.investigationStatus
                          ? activeIncident.investigationStatus.toUpperCase()
                          : 'UNAVAILABLE'}
                      </span>
                    </div>
                    <h2 className="text-[20px] leading-[28px] text-text-primary font-semibold tracking-tight mt-2">
                      {activeIncident.shortTitle}
                    </h2>
                    <p className="text-[13px] text-text-secondary mt-1">
                      {activeIncident.description}
                    </p>
                  </div>

                  <div className="flex flex-col items-start sm:items-end gap-1">
                    <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                      MITRE ATT&CK Tactics
                    </span>
                    <div className="flex items-center gap-1 flex-wrap">
                      {activeIncident.tactics.length === 0 ? (
                        <span className="px-2 py-0.5 rounded bg-surface-container font-mono text-[10px] text-text-muted border border-border-subtle">
                          Not provided by API
                        </span>
                      ) : (
                        activeIncident.tactics.map((tac, idx) => (
                          <span
                            key={tac}
                            className={`px-2 py-0.5 rounded bg-surface-container font-mono text-[10px] border border-border-subtle ${
                              idx === 0 ? 'text-secondary' : 'text-tertiary'
                            }`}
                          >
                            {tac}
                          </span>
                        ))
                      )}
                    </div>
                  </div>
                </div>

                {/* Target, Investigation Status & Score Context Grid (Separated Fields) */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 p-3 rounded-lg bg-surface-container-low border border-border-subtle">
                  <div className="flex flex-col">
                    <span className="font-mono text-[10px] font-semibold text-text-muted">
                      PRIMARY TARGET
                    </span>
                    <span className="font-mono text-[11px] text-text-primary font-semibold truncate mt-0.5">
                      {activeIncident.hasPrimaryHost === false
                        ? 'Unavailable'
                        : activeIncident.scope.primaryTarget}
                    </span>
                    <span className="text-[11px] text-text-secondary truncate">
                      {activeIncident.scope.primaryTargetSub}
                    </span>
                  </div>
                  <div className="flex flex-col">
                    <span className="font-mono text-[10px] font-semibold text-text-muted">
                      INVESTIGATION STATUS
                    </span>
                    <span className="font-mono text-[11px] text-text-primary font-semibold truncate mt-0.5">
                      {activeIncident.investigationStatus
                        ? activeIncident.investigationStatus.toUpperCase()
                        : 'Unavailable'}
                    </span>
                    <span className="text-[11px] text-text-secondary truncate">
                      {activeIncident.hasAssignee
                        ? `Owner: ${activeIncident.assignee}`
                        : 'Owner: Unavailable'}
                    </span>
                  </div>
                  <div className="flex flex-col">
                    <span className="font-mono text-[10px] font-semibold text-text-muted">
                      DETECTED TACTIC
                    </span>
                    <span className="font-mono text-[11px] text-tertiary-container font-semibold truncate mt-0.5">
                      {activeIncident.scope.detectedTactic}
                    </span>
                    <span className="text-[11px] text-text-secondary truncate">
                      {activeIncident.scope.detectedTacticSub}
                    </span>
                  </div>
                  <div className="flex flex-col">
                    <span className="font-mono text-[10px] font-semibold text-text-muted">
                      ML ANOMALY SCORE
                    </span>
                    <div className="flex items-center gap-1 mt-0.5 tabular-nums">
                      <span
                        className={`font-mono text-[11px] font-bold ${
                          activeIncident.hasAnomalyScore
                            ? 'text-status-operational'
                            : 'text-text-muted'
                        }`}
                      >
                        {activeIncident.hasAnomalyScore &&
                        activeIncident.anomalyScore !== null &&
                        activeIncident.anomalyScore !== undefined
                          ? `${activeIncident.anomalyScore} / 100`
                          : 'Unavailable'}
                      </span>
                      {activeIncident.hasAnomalyScore && (
                        <span className="material-symbols-outlined text-[14px] text-status-operational">
                          verified
                        </span>
                      )}
                    </div>
                    <span className="text-[11px] text-text-muted truncate">
                      {activeIncident.scope.aiEngine}
                    </span>
                  </div>
                </div>
              </div>

              {/* Incident Investigation Timeline */}
              <div className="p-5 border-b border-border-subtle">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 mb-4">
                  <div className="flex items-center gap-1.5">
                    <span className="material-symbols-outlined text-primary text-[18px]">
                      timeline
                    </span>
                    <h3 className="text-[16px] font-semibold text-text-primary">
                      Incident Timeline ({activeIncident.timeline.length})
                    </h3>
                  </div>
                  <span className="font-mono text-[11px] text-text-muted">
                    {activeIncident.timeline.length > 0
                      ? 'Chronological Backend Event Sequence'
                      : 'No timeline events returned by API'}
                  </span>
                </div>

                <div className="relative pl-6 space-y-4 before:absolute before:left-2 before:top-2 before:bottom-2 before:w-[2px] before:bg-border-subtle">
                  {activeIncident.timeline.length === 0 ? (
                    <p className="font-mono text-[11px] text-text-muted py-2">
                      Timeline unavailable — backend /api/incidents did not return correlated timeline steps for this incident.
                    </p>
                  ) : (
                    activeIncident.timeline.map((step, idx) => {
                      const dotColor =
                        step.severity === 'critical'
                          ? 'bg-severity-critical'
                          : step.severity === 'high'
                            ? 'bg-severity-high'
                            : step.severity === 'primary'
                              ? 'bg-primary'
                              : step.severity === 'secondary'
                                ? 'bg-secondary animate-pulse'
                                : 'bg-severity-medium';
                      const titleColor =
                        step.severity === 'critical'
                          ? 'text-severity-critical'
                          : step.severity === 'primary'
                            ? 'text-primary'
                            : step.severity === 'secondary'
                              ? 'text-secondary'
                              : 'text-tertiary';
                      return (
                        <div key={idx} className="relative flex flex-col gap-1">
                          <span
                            className={`absolute -left-6 top-1 w-2.5 h-2.5 rounded-full ring-4 ring-surface-card ${dotColor}`}
                          />
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-mono text-[11px] text-text-muted tabular-nums">
                              {step.time}
                            </span>
                            <span className={`font-mono text-[11px] font-semibold ${titleColor}`}>
                              {step.title}
                            </span>
                            <span className="px-1.5 py-0.5 rounded bg-surface-container font-mono text-[10px] text-text-secondary">
                              {step.badge}
                            </span>
                          </div>
                          <p className="text-[12px] text-text-secondary leading-relaxed">
                            {step.description}
                          </p>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Investigation Notes Section */}
              <div className="p-5 border-b border-border-subtle">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 mb-3">
                  <div className="flex items-center gap-1.5">
                    <span className="material-symbols-outlined text-tertiary text-[18px]">
                      sticky_note_2
                    </span>
                    <h3 className="text-[16px] font-semibold text-text-primary">
                      Investigation Notes ({activeIncident.notes?.length ?? 0})
                    </h3>
                  </div>
                  <span className="font-mono text-[11px] text-text-muted">
                    {canMutateBackend
                      ? 'Persistent FastAPI Analyst Notes'
                      : 'Backend Analyst Notes (Sign In to Post)'}
                  </span>
                </div>

                {activeIncident.notes && activeIncident.notes.length > 0 ? (
                  <div className="flex flex-col gap-2.5">
                    {activeIncident.notes.map((note, idx) => (
                      <div
                        key={note.id || idx}
                        className="p-3 rounded-lg bg-surface-container-low border border-border-subtle flex flex-col gap-1.5"
                      >
                        <p className="text-[12px] text-text-primary leading-relaxed">
                          {note.content}
                        </p>
                        {(note.author || note.timestamp) && (
                          <div className="flex items-center gap-2 flex-wrap font-mono text-[10px] text-text-muted">
                            {note.author && (
                              <span className="px-1.5 py-0.5 rounded bg-surface-container text-secondary font-semibold">
                                {note.author}
                              </span>
                            )}
                            {note.timestamp && (
                              <span className="tabular-nums">{note.timestamp}</span>
                            )}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="font-mono text-[11px] text-text-muted py-1">
                    No investigation notes attached to this incident yet.
                  </p>
                )}

                {onAddNote && (
                  <div className="mt-3 pt-3 border-t border-border-subtle/50">
                    {isReadOnlyBackend ? (
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <span className="font-mono text-[11px] text-text-muted">
                          {authSupported
                            ? 'Sign in as an Analyst or Admin to append persistent investigation notes.'
                            : 'Investigation note persistence (/api/incidents/{id}/notes) is unavailable on the connected API.'}
                        </span>
                        {authSupported && onOpenAuth && (
                          <button
                            type="button"
                            onClick={onOpenAuth}
                            className="px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
                          >
                            Sign In to Post Note
                          </button>
                        )}
                      </div>
                    ) : (
                      <form
                        onSubmit={async (e) => {
                          e.preventDefault();
                          const trimmed = noteDraft.trim();
                          if (!trimmed) return;
                          setPostingNote(true);
                          try {
                            await onAddNote(activeIncident.id, trimmed);
                            setNoteDraft('');
                          } finally {
                            setPostingNote(false);
                          }
                        }}
                        className="flex flex-col sm:flex-row gap-2"
                      >
                        <input
                          type="text"
                          aria-label="Add investigation note"
                          value={noteDraft}
                          onChange={(e) => setNoteDraft(e.target.value)}
                          placeholder="Record forensic observation, IOC confirmation, or handoff note..."
                          className="flex-1 px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                        />
                        <button
                          type="submit"
                          disabled={postingNote || !noteDraft.trim()}
                          className="px-3.5 py-2 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors disabled:opacity-50 whitespace-nowrap"
                        >
                          {postingNote ? 'Posting...' : 'Post Note'}
                        </button>
                      </form>
                    )}
                  </div>
                )}
              </div>

              {/* Correlated Raw Signals Table */}
              <div className="p-5">
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-1.5">
                    <span className="material-symbols-outlined text-secondary text-[18px]">
                      table_rows
                    </span>
                    <h3 className="text-[16px] font-semibold text-text-primary">
                      Correlated Raw Signals ({activeIncident.signals.length} Events)
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowRawJsonModal(true)}
                    className="text-primary hover:text-secondary font-mono text-[11px] flex items-center gap-1 transition-colors"
                  >
                    <span>View Raw JSON Telemetry</span>
                    <span className="material-symbols-outlined text-[14px]">open_in_new</span>
                  </button>
                </div>

                <div className="w-full overflow-x-auto rounded-lg bg-surface-container-low border border-border-subtle">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-border-subtle bg-surface-container font-mono text-[10px] font-semibold text-text-muted uppercase">
                        <th className="py-2 px-3">Event ID</th>
                        <th className="py-2 px-3">Timestamp (UTC)</th>
                        <th className="py-2 px-3">Host / Node</th>
                        <th className="py-2 px-3">Source Tool</th>
                        <th className="py-2 px-3">Classification & Reference</th>
                        <th className="py-2 px-3">Severity</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border-subtle font-mono text-[11px] text-text-secondary">
                      {activeIncident.signals.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-4 px-3 text-center text-text-muted">
                            No correlated raw signals linked by /api/incidents yet.
                          </td>
                        </tr>
                      ) : (
                        activeIncident.signals.map((sig) => (
                          <tr key={sig.eventId} className="hover:bg-surface-hover/70 transition-colors">
                            <td className="py-2 px-3 font-semibold text-text-primary whitespace-nowrap">
                              {sig.eventId}
                            </td>
                            <td className="py-2 px-3 text-text-muted tabular-nums whitespace-nowrap">
                              {sig.timestamp}
                            </td>
                            <td className="py-2 px-3 text-text-primary whitespace-nowrap">
                              {sig.host}
                            </td>
                            <td className="py-2 px-3 whitespace-nowrap">
                              <span className="inline-flex items-center gap-1.5">
                                <span
                                  className={`w-2 h-2 rounded-full ${
                                    sig.sourceColor === 'critical'
                                      ? 'bg-severity-critical'
                                      : sig.sourceColor === 'primary'
                                        ? 'bg-primary'
                                        : 'bg-secondary'
                                  }`}
                                />
                                <span>{sig.sourceTool}</span>
                              </span>
                            </td>
                            <td className="py-2 px-3 text-text-primary">
                              <div>{sig.classification}</div>
                              {sig.rawReference && (
                                <div className="text-[10px] text-text-muted">{sig.rawReference}</div>
                              )}
                            </td>
                            <td className="py-2 px-3">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                  sig.severity === 'CRIT'
                                    ? 'bg-severity-critical/15 text-severity-critical'
                                    : sig.severity === 'HIGH'
                                      ? 'bg-severity-high/15 text-severity-high'
                                      : sig.severity === 'MED'
                                        ? 'bg-severity-medium/15 text-severity-medium'
                                        : 'bg-severity-low/15 text-severity-low'
                                }`}
                              >
                                {sig.severity}
                              </span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* SOC Response & Orchestration Action Bar */}
              <div className="p-5 bg-surface-container-low border-t border-border-subtle flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-text-secondary text-[12px]">
                  <span className="material-symbols-outlined text-[20px] text-tertiary">
                    {isReadOnlyBackend ? 'lock' : 'gavel'}
                  </span>
                  <div className="flex flex-col">
                    <span className="font-mono text-[11px] text-text-primary font-semibold">
                      {isReadOnlyBackend
                        ? authSupported
                          ? 'Analyst Sign-In Required for Mutations'
                          : 'Read-Only Backend Incident View'
                        : isBackendConnected
                          ? 'Authenticated Live Incident & SOAR Dry-Run Gate'
                          : 'Backend Required for Persistent Actions'}
                    </span>
                    <span className="text-[11px] text-text-muted">
                      {isReadOnlyBackend
                        ? authSupported
                          ? 'Sign in with an Analyst or Admin account to update incident status or stage SOAR containment dry-runs.'
                          : 'Connected FastAPI deployment does not expose incident mutation, /api/auth, or /api/soar endpoints.'
                        : isBackendConnected
                          ? `Incident status patches persist to ${formatDatabaseLabel(systemStatus.databaseBackend)}; containment actions stage safely in /api/soar/queue.`
                          : 'Connect the backend to save incident and response actions.'}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2 flex-wrap">
                  {isReadOnlyBackend && authSupported && onOpenAuth && (
                    <button
                      type="button"
                      onClick={onOpenAuth}
                      className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors whitespace-nowrap"
                    >
                      <span className="material-symbols-outlined text-[16px]">login</span>
                      <span>Sign In to Triage</span>
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={isReadOnlyBackend}
                    title={
                      isReadOnlyBackend
                        ? 'Unavailable: backend SOAR playbook endpoint & authorization not implemented.'
                        : activeIncident.playbookName
                    }
                    onClick={() => {
                      if (!isReadOnlyBackend) onDispatchPlaybook(activeIncident);
                    }}
                    className={`flex items-center gap-1.5 px-3 py-2 rounded-lg border text-[12px] font-semibold transition-all whitespace-nowrap ${
                      isReadOnlyBackend
                        ? 'bg-surface-container text-text-muted border-border-subtle opacity-55 cursor-not-allowed'
                        : 'bg-surface-card hover:bg-surface-hover text-text-primary border-border-subtle'
                    }`}
                  >
                    <span className="material-symbols-outlined text-secondary text-[16px]">
                      play_circle
                    </span>
                    <span>{activeIncident.playbookName}</span>
                  </button>

                  <button
                    type="button"
                    disabled={isReadOnlyBackend}
                    title={
                      isReadOnlyBackend
                        ? 'Unavailable: backend host isolation endpoint & authorization not implemented.'
                        : activeIncident.isolateTarget
                    }
                    onClick={() => {
                      if (!isReadOnlyBackend) onQueueIsolation(activeIncident);
                    }}
                    className={`flex items-center gap-1.5 px-3 py-2 rounded-lg border text-[12px] font-semibold transition-all whitespace-nowrap ${
                      isReadOnlyBackend
                        ? 'bg-surface-container text-text-muted border-border-subtle opacity-55 cursor-not-allowed'
                        : 'bg-severity-critical/15 hover:bg-severity-critical/25 text-severity-critical border-severity-critical/30'
                    }`}
                  >
                    <span className="material-symbols-outlined text-[16px]">
                      do_not_disturb_on
                    </span>
                    <span>{activeIncident.isolateTarget}</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleExportEvidence}
                    aria-label="Export evidence package JSON"
                    title="Export Evidence Package"
                    className="p-2 rounded-lg bg-surface-card hover:bg-surface-hover text-text-secondary hover:text-text-primary border border-border-subtle transition-all"
                  >
                    <span className="material-symbols-outlined text-[18px]">
                      download_for_offline
                    </span>
                  </button>

                  <button
                    type="button"
                    disabled={isReadOnlyBackend}
                    title={
                      isReadOnlyBackend
                        ? 'Unavailable: PATCH /api/incidents/{id} & analyst auth not implemented in backend.'
                        : activeIncident.status === 'resolved'
                          ? 'Reopen Case'
                          : 'Mark Resolved'
                    }
                    onClick={() => {
                      if (!isReadOnlyBackend) {
                        onUpdateIncidentStatus(
                          activeIncident.id,
                          activeIncident.status === 'resolved' ? 'open' : 'resolved'
                        );
                      }
                    }}
                    className={`flex items-center gap-1.5 px-3 py-2 rounded-lg text-[12px] font-semibold transition-all whitespace-nowrap ${
                      isReadOnlyBackend
                        ? 'bg-surface-container text-text-muted border border-border-subtle opacity-55 cursor-not-allowed'
                        : 'bg-primary hover:bg-secondary text-on-primary'
                    }`}
                  >
                    <span className="material-symbols-outlined text-[16px]">check_circle</span>
                    <span>
                      {activeIncident.status === 'resolved' ? 'Reopen Case' : 'Mark Resolved'}
                    </span>
                  </button>
                </div>
              </div>
            </div>

            {/* Live Contextual Guidance Card */}
            <div className="p-4 rounded-lg bg-surface-card border border-border-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="p-1.5 rounded bg-primary/10 text-primary mt-0.5 shrink-0">
                  <span className="material-symbols-outlined text-[20px]">psychology</span>
                </div>
                <div className="flex flex-col">
                  <span className="font-mono text-[11px] text-primary font-semibold">
                    {activeIncident.hasRecommendation === false
                      ? 'Backend Guidance Status'
                      : 'AI-Generated Recommendation (Analyst Review Required)'}
                  </span>
                  <p className="text-[12px] text-text-secondary mt-0.5 leading-relaxed">
                    {activeIncident.recommendation}
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={!activeIncident.linkedAlertId}
                title={
                  activeIncident.linkedAlertId
                    ? `Open ${activeIncident.linkedAlertId} in AI Investigation`
                    : 'No linked event_id provided by /api/incidents'
                }
                onClick={() => {
                  if (activeIncident.linkedAlertId) {
                    onInspectInAi(activeIncident.linkedAlertId);
                  }
                }}
                className={`px-3 py-1.5 rounded-lg font-mono text-[11px] font-semibold shrink-0 whitespace-nowrap ${
                  activeIncident.linkedAlertId
                    ? 'bg-surface-container-low hover:bg-surface-hover text-primary'
                    : 'bg-surface-container text-text-muted cursor-not-allowed opacity-60'
                }`}
              >
                {activeIncident.linkedAlertId
                  ? 'Open in AI Investigation →'
                  : 'No Linked Alert Event'}
              </button>
            </div>
          </section>
        )}
      </div>

      {/* Raw JSON Modal */}
      {showRawJsonModal && activeIncident && (
        <div
          className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4"
          onClick={() => setShowRawJsonModal(false)}
        >
          <div
            className="w-full max-w-2xl rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-4 py-3 bg-surface-container-low border-b border-border-subtle">
              <span className="font-mono text-[12px] text-primary font-semibold">
                Raw Telemetry Dossier · {activeIncident.id}
              </span>
              <button
                type="button"
                onClick={() => setShowRawJsonModal(false)}
                className="p-1 rounded text-text-muted hover:text-text-primary"
              >
                <span className="material-symbols-outlined text-[18px]">close</span>
              </button>
            </div>
            <pre className="p-4 font-mono text-[11px] text-text-secondary overflow-auto max-h-[60vh]">
              {JSON.stringify(activeIncident, null, 2)}
            </pre>
          </div>
        </div>
      )}

      {/* Create Manual Incident Modal */}
      {showCreateModal && (
        <div
          className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4"
          onClick={() => setShowCreateModal(false)}
        >
          <form
            onSubmit={handleCreateSubmit}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-lg rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden"
          >
            <div className="flex items-center justify-between px-5 py-3.5 bg-surface-container-low border-b border-border-subtle">
              <span className="font-mono text-[12px] text-primary font-semibold">
                Create Manual Security Incident
              </span>
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="p-1 rounded text-text-muted hover:text-text-primary"
              >
                <span className="material-symbols-outlined text-[18px]">close</span>
              </button>
            </div>
            <div className="p-5 flex flex-col gap-3">
              <label className="flex flex-col gap-1">
                <span className="font-mono text-[11px] text-text-secondary">Incident Summary</span>
                <input
                  type="text"
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="e.g., Suspicious SSH lateral hop from staging runner"
                  className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[13px] border border-border-subtle focus:outline-none focus:border-primary"
                />
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="flex flex-col gap-1">
                  <span className="font-mono text-[11px] text-text-secondary">
                    Primary Target Host
                  </span>
                  <input
                    type="text"
                    required
                    value={newHost}
                    onChange={(e) => setNewHost(e.target.value)}
                    placeholder="Enter the affected host"
                    className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                  />
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-mono text-[11px] text-text-secondary">Severity Level</span>
                  <select
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as Severity)}
                    className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                  >
                    <option value="critical">Critical P1</option>
                    <option value="high">High P2</option>
                    <option value="medium">Medium P3</option>
                    <option value="low">Low P4</option>
                  </select>
                </label>
              </div>

              <label className="flex flex-col gap-1">
                <span className="font-mono text-[11px] text-text-secondary">
                  MITRE ATT&CK Primary Tactic
                </span>
                <input
                  type="text"
                  value={newTactic}
                  onChange={(e) => setNewTactic(e.target.value)}
                  className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                />
              </label>

              <label className="flex flex-col gap-1">
                <span className="font-mono text-[11px] text-text-secondary">
                  Details / Context (Optional)
                </span>
                <textarea
                  rows={2}
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  placeholder="Initial triage summary or affected service details..."
                  className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[12px] border border-border-subtle focus:outline-none focus:border-primary resize-none"
                />
              </label>
            </div>
            <div className="px-5 py-3 bg-surface-container-low border-t border-border-subtle flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="px-3 py-1.5 rounded-lg bg-surface-card text-text-secondary hover:text-text-primary text-[12px]"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 rounded-lg bg-primary text-on-primary font-semibold text-[12px] hover:bg-secondary transition-colors"
              >
                Open Incident Dossier
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
