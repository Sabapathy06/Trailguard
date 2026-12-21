import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertEvent,
  AuditEntry,
  AuthSession,
  AuthStatus,
  CapabilityStatusItem,
  DataOrigin,
  EndpointCapabilityStatus,
  RbacPermissions,
  ResponseQueueItem,
  Severity,
  SoarActiveResponseConfig,
  SoarTierSummary,
  SystemStatus,
} from '../types/soc';
import {
  buildSystemEndpointStatuses,
  formatDatabaseLabel,
  formatDisplayTimestamp,
} from '../utils/socAnalytics';
import { fetchSoarConfigApi, fetchSoarTiersApi } from '../services/trailguardApi';
import { CapabilityStatusPanel } from '../components/CapabilityStatusPanel';
import { ConfirmActionModal } from '../components/ConfirmActionModal';
import { ResilienceBenchmarkPanel } from '../components/ResilienceBenchmarkPanel';

export interface SoarActionOutcome {
  ok: boolean;
  error?: string;
}

interface ResponseQueueProps {
  queue: ResponseQueueItem[];
  systemStatus: SystemStatus;
  soarSupported?: boolean;
  authSupported?: boolean;
  rbac?: RbacPermissions;
  onOpenAuth?: () => void;
  onApprove: (id: string) => Promise<SoarActionOutcome> | SoarActionOutcome | void;
  onReject: (id: string) => Promise<SoarActionOutcome> | SoarActionOutcome | void;
  onRollback?: (id: string) => Promise<SoarActionOutcome> | SoarActionOutcome | void;
}

type PendingConfirm =
  | { kind: 'approve'; item: ResponseQueueItem }
  | { kind: 'rollback'; item: ResponseQueueItem }
  | null;

export const ResponseQueueView: React.FC<ResponseQueueProps> = ({
  queue,
  systemStatus,
  soarSupported = false,
  authSupported = false,
  rbac,
  onOpenAuth,
  onApprove,
  onReject,
  onRollback,
}) => {
  const [arConfig, setArConfig] = useState<SoarActiveResponseConfig | null>(null);
  const [tierSummary, setTierSummary] = useState<SoarTierSummary | null>(null);
  const [actionInFlightId, setActionInFlightId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm>(null);

  const isBackendConnected = systemStatus.connectionState === 'connected';
  const canReadQueue = isBackendConnected && soarSupported && Boolean(rbac?.canReadSoar);
  // Matches backend/app/main.py: approve/reject/rollback ALL require_admin.
  const canApproveOrReject = isBackendConnected && soarSupported && Boolean(rbac?.canApproveOrRejectSoar);
  const canRollback = isBackendConnected && soarSupported && Boolean(rbac?.canRollbackSoar);
  const isLiveMode = arConfig?.mode === 'live' && Boolean(arConfig?.wazuh_api_configured);
  const isAnalystReadOnlyReview =
    isBackendConnected && soarSupported && rbac?.role === 'analyst' && !canApproveOrReject;

  useEffect(() => {
    if (!isBackendConnected || !soarSupported) {
      setArConfig(null);
      setTierSummary(null);
      return;
    }
    let active = true;
    void fetchSoarConfigApi().then((res) => {
      if (active && res.data) {
        setArConfig(res.data);
      }
    });
    void fetchSoarTiersApi().then((res) => {
      if (active && res.data) {
        setTierSummary(res.data);
      }
    });
    return () => {
      active = false;
    };
  }, [isBackendConnected, soarSupported, queue.length]);

  const executeApprove = async (item: ResponseQueueItem) => {
    if (actionInFlightId || !canApproveOrReject) return;
    setActionError(null);
    setActionInFlightId(item.id);
    try {
      const outcome = await onApprove(item.id);
      if (outcome && outcome.ok === false) {
        setActionError(outcome.error ?? `Failed to approve ${item.id}.`);
      }
    } finally {
      setActionInFlightId(null);
      setPendingConfirm(null);
    }
  };

  const executeReject = async (item: ResponseQueueItem) => {
    if (actionInFlightId || !canApproveOrReject) return;
    setActionError(null);
    setActionInFlightId(item.id);
    try {
      const outcome = await onReject(item.id);
      if (outcome && outcome.ok === false) {
        setActionError(outcome.error ?? `Failed to reject ${item.id}.`);
      }
    } finally {
      setActionInFlightId(null);
    }
  };

  const executeRollback = async (item: ResponseQueueItem) => {
    if (actionInFlightId || !canRollback || !onRollback) return;
    setActionError(null);
    setActionInFlightId(item.id);
    try {
      const outcome = await onRollback(item.id);
      if (outcome && outcome.ok === false) {
        setActionError(outcome.error ?? `Rollback failed for ${item.id}.`);
      }
    } finally {
      setActionInFlightId(null);
      setPendingConfirm(null);
    }
  };

  const requestApprove = (item: ResponseQueueItem) => {
    if (!canApproveOrReject || actionInFlightId) return;
    if (isLiveMode || item.risk === 'HIGH') {
      setPendingConfirm({ kind: 'approve', item });
    } else {
      void executeApprove(item);
    }
  };

  const requestRollback = (item: ResponseQueueItem) => {
    if (!canRollback || actionInFlightId) return;
    setPendingConfirm({ kind: 'rollback', item });
  };

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
            OPERATIONS / TIERED ACTIVE RESPONSE
          </span>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            Response Queue
          </h1>
          <p className="text-[14px] text-text-secondary">
            Tiered SOAR containment with automatic low-risk telemetry actions (Tier 1) and Admin-approved reversible enforcement (Tier 2).
          </p>
        </div>
        <span
          className={`px-2.5 py-1 rounded-full font-mono text-[11px] font-semibold uppercase self-start whitespace-nowrap ${
            isBackendConnected && soarSupported
              ? !rbac?.isAuthenticated
                ? 'bg-severity-medium/15 text-severity-medium'
                : isLiveMode
                  ? 'bg-severity-high/15 text-severity-high'
                  : 'bg-status-operational/15 text-status-operational'
              : isBackendConnected && !soarSupported
                ? 'bg-severity-critical/15 text-severity-critical'
                : 'bg-severity-medium/15 text-severity-medium'
          }`}
        >
          {isBackendConnected
            ? !soarSupported
              ? 'SOAR Bridge: UNAVAILABLE (404)'
              : !rbac?.isAuthenticated
                ? 'SOAR Bridge: SIGN IN REQUIRED'
                : isLiveMode
                  ? 'Active Response: LIVE WAZUH'
                  : 'SOAR Bridge: SAFE DRY-RUN'
            : 'SOAR Bridge: DISCONNECTED'}
        </span>
      </div>

      {isBackendConnected && soarSupported && arConfig && (
        <div className="p-3.5 rounded-lg bg-surface-card border border-border-subtle/70 flex flex-col lg:flex-row lg:items-center justify-between gap-2 text-[11px] font-mono">
          <div className="text-text-secondary leading-relaxed">
            <span className="text-text-primary font-semibold">
              Enforcement Mode: {isLiveMode ? 'LIVE (Wazuh Manager API)' : 'DRY-RUN (no host changes)'}
            </span>
            {' · '}
            Wazuh API: {arConfig.wazuh_api_configured ? 'configured' : 'not configured'}
            {' · '}
            Allowlists: {arConfig.allowlist_counts.ips} IP / {arConfig.allowlist_counts.users} users / {arConfig.allowlist_counts.hosts} hosts
            {' · '}
            Private LAN block: {arConfig.allow_private_ip_block ? 'allowed' : 'blocked'}
          </div>
          <span className="text-text-muted shrink-0">
            {canApproveOrReject
              ? 'Admin permissions active (approve / reject / rollback)'
              : isAnalystReadOnlyReview
                ? 'Analyst view: read queue & stage proposals (Admin executes)'
                : 'RBAC enforced server-side'}
          </span>
        </div>
      )}

      {isBackendConnected && !soarSupported && (
        <div className="p-3.5 rounded-lg bg-surface-card border border-severity-critical/30 flex items-center gap-2.5">
          <span className="material-symbols-outlined text-severity-critical text-[18px] shrink-0">
            link_off
          </span>
          <span className="font-mono text-[11px] text-text-secondary">
            FastAPI backend is connected, but /api/soar/* endpoints are not mounted on the active API deployment. Containment controls remain disabled.
          </span>
        </div>
      )}

      {isBackendConnected && soarSupported && !rbac?.canReadSoar && (
        <div className="p-3.5 rounded-lg bg-surface-card border border-severity-medium/30 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="flex items-center gap-2.5">
            <span className="material-symbols-outlined text-severity-medium text-[18px] shrink-0">
              lock
            </span>
            <span className="font-mono text-[11px] text-text-secondary">
              {authSupported
                ? 'Sign in with an Analyst or Admin account to inspect /api/soar/queue. Admin role is required to approve, reject, or roll back containment actions.'
                : 'SOAR endpoints require authentication (/api/auth is not active).'}
            </span>
          </div>
          {authSupported && onOpenAuth && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="px-3 py-1.5 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors self-start sm:self-auto shrink-0"
            >
              Sign In
            </button>
          )}
        </div>
      )}

      {isAnalystReadOnlyReview && (
        <div
          role="status"
          className="p-3 rounded-lg bg-surface-card border border-primary/30 flex items-center gap-2.5 font-mono text-[11px] text-text-secondary"
        >
          <span className="material-symbols-outlined text-primary text-[18px] shrink-0">
            admin_panel_settings
          </span>
          <span>
            Signed in as <strong className="text-text-primary">ANALYST</strong>. You can view the SOAR queue and stage new proposals from Alerts/Incidents, while <strong className="text-text-primary">Approve</strong>, <strong className="text-text-primary">Reject</strong>, and <strong className="text-text-primary">Rollback</strong> require an <strong className="text-text-primary">ADMIN</strong> account (HTTP 403 enforced by backend).
          </span>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          className="p-3 rounded-lg bg-severity-critical/10 border border-severity-critical/30 flex items-center justify-between gap-2 font-mono text-[11px] text-severity-critical"
        >
          <span>{actionError}</span>
          <button
            type="button"
            onClick={() => setActionError(null)}
            aria-label="Dismiss action error"
            className="underline shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Tier 1: Automatic Low-Risk Containment */}
      <section className="rounded-xl bg-surface-card border border-border-subtle/60 p-5 flex flex-col gap-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <span className="px-2 py-0.5 rounded bg-primary/15 text-primary font-mono text-[10px] font-semibold uppercase">
                Tier 1 · Automatic
              </span>
              <h2 className="text-[16px] font-semibold text-text-primary">
                Low-Risk Automated Containment
              </h2>
            </div>
            <p className="text-[12px] text-text-secondary mt-0.5">
              Non-disruptive telemetry actions executed automatically by backend policy (logging escalation, host watchlists, tagging).
            </p>
          </div>
          {tierSummary && (
            <span className="font-mono text-[11px] text-primary font-semibold tabular-nums shrink-0">
              {tierSummary.tier1_total_executed} executed · {tierSummary.host_watchlists.length} watched hosts
            </span>
          )}
        </div>

        {!isBackendConnected || !soarSupported ? (
          <div className="p-3.5 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
            Connect to a compatible FastAPI backend to load Tier 1 automated actions.
          </div>
        ) : !tierSummary || tierSummary.recent_tier1_actions.length === 0 ? (
          <div className="p-3.5 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
            No automatic Tier 1 containment actions recorded yet.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {tierSummary.recent_tier1_actions.slice(0, 6).map((act) => (
              <div
                key={act.auto_id}
                className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50 flex flex-col gap-1 font-mono text-[11px]"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-primary font-semibold">{act.action_type}</span>
                  <span className="text-[10px] text-text-muted tabular-nums">{act.executed_at}</span>
                </div>
                <span className="text-text-primary truncate">{act.target}</span>
                <span className="text-[10px] text-text-muted line-clamp-2">{act.detail}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Tier 2: Human Approval Required */}
      <section className="rounded-xl bg-surface-card overflow-hidden border border-border-subtle/60">
        <div className="p-4 border-b border-border-subtle/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <span className="px-2 py-0.5 rounded bg-severity-high/15 text-severity-high font-mono text-[10px] font-semibold uppercase">
                Tier 2 · Approval Gated
              </span>
              <h2 className="text-[16px] font-semibold text-text-primary">
                Human-Approved Containment &amp; Rollback Queue
              </h2>
            </div>
            <p className="text-[12px] text-text-secondary mt-0.5">
              High-impact actions require explicit Admin approval. Live mode and rollback operations require secondary confirmation.
            </p>
          </div>
          <span className="font-mono text-[11px] text-text-muted tabular-nums shrink-0">
            {queue.filter((i) => i.status === 'PENDING BACKEND SOAR').length} pending approval
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-[12px]">
            <thead>
              <tr className="bg-surface-container-low font-mono text-[11px] text-text-muted uppercase">
                <th className="py-3 px-4">Queue ID</th>
                <th className="py-3 px-4">Proposed Action</th>
                <th className="py-3 px-4">Target Asset</th>
                <th className="py-3 px-4">Source</th>
                <th className="py-3 px-4">Risk</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Review (Admin)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle/50">
              {queue.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 px-4 text-center font-mono text-[11px] text-text-muted">
                    {canReadQueue
                      ? 'No Tier 2 containment proposals queued.'
                      : 'Sign in as Analyst or Admin while connected to inspect queued proposals.'}
                  </td>
                </tr>
              ) : (
                queue.map((item) => {
                  const isBusy = actionInFlightId === item.id;
                  const approveTitle = !isBackendConnected || !soarSupported
                    ? 'SOAR backend unavailable'
                    : !canApproveOrReject
                      ? 'Admin role required to approve containment actions'
                      : isLiveMode
                        ? 'Send reversible active-response command to Wazuh Manager (confirmation required)'
                        : 'Approve proposal in dry-run mode (no host changes)';
                  const rejectTitle = !isBackendConnected || !soarSupported
                    ? 'SOAR backend unavailable'
                    : !canApproveOrReject
                      ? 'Admin role required to reject containment proposals'
                      : 'Reject containment proposal';
                  return (
                    <tr key={item.id} className="hover:bg-surface-hover/60 transition-colors">
                      <td className="py-3 px-4 font-mono text-[11px] text-primary font-semibold whitespace-nowrap">
                        {item.id}
                      </td>
                      <td className="py-3 px-4">
                        <div className="text-text-primary font-medium">{item.action}</div>
                        {item.executionDetail && (
                          <div
                            className="font-mono text-[10px] text-text-muted mt-0.5 max-w-[360px] truncate"
                            title={item.executionDetail}
                          >
                            {item.executionDetail}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                        {item.target}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-secondary whitespace-nowrap">
                        {item.sourceRef}
                      </td>
                      <td className="py-3 px-4">
                        <span
                          className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold ${
                            item.risk === 'HIGH'
                              ? 'bg-severity-critical/15 text-severity-critical'
                              : 'bg-severity-medium/15 text-severity-medium'
                          }`}
                        >
                          {item.risk}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] whitespace-nowrap">
                        <span
                          className={
                            item.rolledBackAt
                              ? 'text-severity-medium'
                              : item.status === 'EXECUTED' || item.status === 'APPROVED DRY-RUN'
                                ? 'text-status-operational'
                                : item.status === 'REJECTED'
                                  ? 'text-text-muted'
                                  : 'text-severity-high'
                          }
                        >
                          {item.rolledBackAt ? 'ROLLED BACK' : item.status}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {item.status === 'PENDING BACKEND SOAR' ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={!canApproveOrReject || Boolean(actionInFlightId)}
                              title={approveTitle}
                              onClick={() => requestApprove(item)}
                              className={`px-2.5 py-1 rounded font-mono text-[11px] font-semibold transition-colors ${
                                !canApproveOrReject || Boolean(actionInFlightId)
                                  ? 'bg-surface-container text-text-muted opacity-55 cursor-not-allowed'
                                  : 'bg-primary text-on-primary hover:bg-secondary'
                              }`}
                            >
                              {isBusy
                                ? 'Processing...'
                                : !canApproveOrReject
                                  ? 'Admin Only'
                                  : isLiveMode
                                    ? 'Approve & Execute'
                                    : 'Approve (Dry-Run)'}
                            </button>
                            <button
                              type="button"
                              disabled={!canApproveOrReject || Boolean(actionInFlightId)}
                              title={rejectTitle}
                              onClick={() => void executeReject(item)}
                              className={`px-2.5 py-1 rounded font-mono text-[11px] transition-colors ${
                                !canApproveOrReject || Boolean(actionInFlightId)
                                  ? 'bg-surface-container text-text-muted opacity-55 cursor-not-allowed'
                                  : 'bg-surface-container text-text-secondary hover:text-severity-critical'
                              }`}
                            >
                              Reject
                            </button>
                          </div>
                        ) : item.canRollback && onRollback ? (
                          <button
                            type="button"
                            disabled={!canRollback || Boolean(actionInFlightId)}
                            title={
                              canRollback
                                ? 'Undo containment action via backend rollback endpoint'
                                : 'Admin role required to roll back containment actions'
                            }
                            onClick={() => requestRollback(item)}
                            className="px-2.5 py-1 rounded font-mono text-[11px] font-semibold bg-severity-medium/15 text-severity-medium hover:bg-severity-medium/25 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                          >
                            {isBusy ? 'Rolling back...' : canRollback ? 'Rollback / Undo' : 'Admin Only'}
                          </button>
                        ) : (
                          <span className="font-mono text-[11px] text-text-muted">
                            {item.rolledBackBy
                              ? `undo:${item.rolledBackBy} · `
                              : item.reviewedBy
                                ? `${item.reviewedBy} · `
                                : ''}
                            {item.rolledBackAt || item.timestamp}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <ConfirmActionModal
        open={Boolean(pendingConfirm)}
        title={
          pendingConfirm?.kind === 'rollback'
            ? 'Confirm Active Response Rollback'
            : isLiveMode
              ? 'Confirm Live Containment Execution'
              : 'Confirm High-Risk Dry-Run Approval'
        }
        operationLabel={pendingConfirm?.item.action ?? ''}
        target={pendingConfirm?.item.target ?? ''}
        modeLabel={
          pendingConfirm?.kind === 'rollback'
            ? isLiveMode
              ? 'LIVE ROLLBACK (Wazuh API)'
              : 'DRY-RUN ROLLBACK'
            : isLiveMode
              ? 'LIVE EXECUTION (Wazuh API)'
              : 'DRY-RUN (no host changes)'
        }
        tone={isLiveMode || pendingConfirm?.kind === 'rollback' ? 'critical' : 'warning'}
        submitting={Boolean(actionInFlightId)}
        consequences={
          pendingConfirm?.kind === 'rollback'
            ? 'TrailGuard will send a rollback request to the backend and wait for server confirmation before marking this containment action as ROLLED BACK.'
            : isLiveMode
              ? 'This will dispatch a live active-response command through the configured Wazuh Manager API targeting the asset above. Ensure safety allowlists and escalation context are verified.'
              : 'This action is marked HIGH risk. Approving in dry-run mode records the decision in the backend audit ledger without making changes to host firewalls or sessions.'
        }
        confirmLabel={
          pendingConfirm?.kind === 'rollback'
            ? 'Confirm Rollback'
            : isLiveMode
              ? 'Execute Live Action'
              : 'Approve Dry-Run'
        }
        onCancel={() => {
          if (!actionInFlightId) setPendingConfirm(null);
        }}
        onConfirm={() => {
          if (!pendingConfirm) return;
          if (pendingConfirm.kind === 'rollback') {
            void executeRollback(pendingConfirm.item);
          } else {
            void executeApprove(pendingConfirm.item);
          }
        }}
      />
    </div>
  );
};

interface LogManagementProps {
  alerts: AlertEvent[];
  dataOrigin: DataOrigin;
  isLoading?: boolean;
  apiError?: string | null;
  authSupported?: boolean;
  onOpenAuth?: () => void;
  onRetry?: () => void;
}

const LOG_PAGE_SIZE = 25;

export const LogManagementView: React.FC<LogManagementProps> = ({
  alerts,
  dataOrigin,
  isLoading = false,
  apiError = null,
  authSupported = false,
  onOpenAuth,
  onRetry,
}) => {
  const isAuthError = Boolean(
    apiError && /\b401\b|auth_required|invalid_token|unauthorized/i.test(apiError)
  );
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [page, setPage] = useState(1);

  const sourceOptions = useMemo(() => {
    const set = new Set<string>();
    for (const a of alerts) {
      if (a.sourceTool && a.hasSourceTool !== false) set.add(a.sourceTool);
    }
    return Array.from(set).sort();
  }, [alerts]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return alerts.filter((a) => {
      if (severityFilter !== 'all' && a.severity !== severityFilter) return false;
      if (sourceFilter !== 'all' && a.sourceTool !== sourceFilter) return false;
      if (!q) return true;
      return (
        a.id.toLowerCase().includes(q) ||
        a.event_id.toLowerCase().includes(q) ||
        a.host.toLowerCase().includes(q) ||
        a.sourceTool.toLowerCase().includes(q) ||
        a.raw_reference.toLowerCase().includes(q) ||
        JSON.stringify(a.rawPayload).toLowerCase().includes(q)
      );
    });
  }, [alerts, query, severityFilter, sourceFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / LOG_PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageItems = filtered.slice((safePage - 1) * LOG_PAGE_SIZE, safePage * LOG_PAGE_SIZE);

  useEffect(() => {
    setPage(1);
  }, [query, severityFilter, sourceFilter]);

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
              OPERATIONS / NORMALIZED TELEMETRY ARCHIVE
            </span>
            {dataOrigin === 'backend' ? (
              <span className="px-2 py-0.5 rounded bg-status-operational/15 text-status-operational font-mono text-[10px] font-semibold uppercase">
                Live FastAPI Event Feed
              </span>
            ) : (
              <span className="px-2 py-0.5 rounded bg-severity-medium/15 text-severity-medium font-mono text-[10px] font-semibold uppercase">
                No Live Telemetry
              </span>
            )}
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            Log Management
          </h1>
          <p className="text-[14px] text-text-secondary">
            Normalized telemetry records synced from the active backend alert feed.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-full sm:w-64">
            <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-text-muted text-[18px]">
              search
            </span>
            <input
              type="text"
              aria-label="Filter telemetry logs"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter raw logs, host, rule..."
              className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-card text-[12px] text-text-primary placeholder:text-text-muted border border-border-subtle focus:outline-none focus:border-primary"
            />
          </div>
          <select
            aria-label="Filter logs by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
            className="px-2.5 py-2 rounded-lg bg-surface-card text-[12px] text-text-primary border border-border-subtle focus:outline-none focus:border-primary"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            aria-label="Filter logs by source"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="px-2.5 py-2 rounded-lg bg-surface-card text-[12px] text-text-primary border border-border-subtle focus:outline-none focus:border-primary"
          >
            <option value="all">All Sources</option>
            {sourceOptions.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>
        </div>
      </div>

      {apiError && (dataOrigin === 'backend' || isAuthError) && (
        <div
          role="alert"
          className="p-3 rounded-lg bg-severity-critical/10 border border-severity-critical/30 flex flex-wrap items-center justify-between gap-3"
        >
          <span className="font-mono text-[11px] text-severity-critical">
            Failed to load telemetry logs: {apiError}
          </span>
          <div className="flex items-center gap-2 shrink-0">
            {isAuthError && authSupported && onOpenAuth && (
              <button
                type="button"
                onClick={onOpenAuth}
                className="px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold"
              >
                Sign In
              </button>
            )}
            {onRetry && (
              <button
                type="button"
                onClick={onRetry}
                className="px-2.5 py-1 rounded bg-surface-container text-text-primary hover:bg-surface-hover font-mono text-[11px] font-semibold"
              >
                Retry
              </button>
            )}
          </div>
        </div>
      )}

      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col gap-2 font-mono text-[11px]">
        {isLoading ? (
          [0, 1, 2].map((i) => (
            <div key={i} className="h-16 rounded-lg bg-surface-container-low animate-pulse" />
          ))
        ) : pageItems.length === 0 ? (
          <div className="py-8 text-center text-text-muted">
            {alerts.length === 0
              ? 'No telemetry records returned by backend /api/alerts.'
              : 'No logs match the active search and filter criteria.'}
          </div>
        ) : (
          pageItems.map((a) => (
            <div
              key={a.event_id || a.id}
              className="p-3 rounded-lg bg-surface-container-low flex flex-col gap-1 hover:bg-surface-hover transition-colors"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-primary font-semibold">{a.timestamp}</span>
                  <span className="uppercase text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-text-secondary">
                    {a.severity}
                  </span>
                  <span className="text-secondary">
                    [{a.hasSourceTool === false ? 'Source unavailable' : a.sourceTool}]
                  </span>
                  <span className="text-text-primary">
                    {a.hasHost === false ? 'Host unavailable' : a.host}
                  </span>
                </div>
                <span className="text-text-muted">
                  {a.attributes.sha256 && !a.attributes.sha256.startsWith('Not provided')
                    ? `sha256:${a.attributes.sha256}`
                    : `ref:${a.raw_reference}`}
                </span>
              </div>
              <div className="text-text-secondary overflow-x-auto">
                <code>{JSON.stringify({ event_id: a.event_id, id: a.id, ...a.rawPayload })}</code>
              </div>
            </div>
          ))
        )}
      </div>

      {filtered.length > LOG_PAGE_SIZE && (
        <div className="flex items-center justify-between font-mono text-[11px] text-text-secondary">
          <span>
            Showing {(safePage - 1) * LOG_PAGE_SIZE + 1}–{Math.min(safePage * LOG_PAGE_SIZE, filtered.length)} of {filtered.length} logs
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-2.5 py-1 rounded bg-surface-card border border-border-subtle hover:bg-surface-hover disabled:opacity-50"
            >
              Previous
            </button>
            <span className="tabular-nums">
              Page {safePage} / {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="px-2.5 py-1 rounded bg-surface-card border border-border-subtle hover:bg-surface-hover disabled:opacity-50"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

interface PerformanceViewProps {
  systemStatus: SystemStatus;
  isLoading?: boolean;
  apiError?: string | null;
  lastSuccessfulSync?: string | null;
  endpointStatuses?: EndpointCapabilityStatus[];
  capabilities?: CapabilityStatusItem[];
  onRefreshHealth: () => void;
  canMutate?: boolean;
  onToast?: (msg: string, tone?: 'success' | 'info' | 'warning' | 'error') => void;
}

export const PerformanceView: React.FC<PerformanceViewProps> = ({
  systemStatus,
  isLoading = false,
  apiError = null,
  lastSuccessfulSync = null,
  endpointStatuses,
  capabilities = [],
  onRefreshHealth,
  canMutate = false,
  onToast,
}) => {
  const isConnected = systemStatus.connectionState === 'connected';
  const dbLabel = formatDatabaseLabel(systemStatus.databaseBackend);
  const resolvedEndpoints =
    endpointStatuses && endpointStatuses.length > 0
      ? endpointStatuses
      : systemStatus.endpoints && systemStatus.endpoints.length > 0
        ? systemStatus.endpoints
        : buildSystemEndpointStatuses({
            health: systemStatus,
            alertsOk: isConnected ? true : null,
            incidentsOk: isConnected ? true : null,
            metricsOk: isConnected ? true : null,
            lastSuccessfulSync: lastSuccessfulSync ?? systemStatus.lastSuccessfulSync,
          });

  const activeEndpointCount = resolvedEndpoints.filter((e) => e.status === 'connected').length;
  const syncStamp = lastSuccessfulSync ?? systemStatus.lastSuccessfulSync ?? null;
  const syncDisplay = syncStamp ? formatDisplayTimestamp(syncStamp) : 'Not synced yet';
  const dbStatusLabel = systemStatus.database
    ? systemStatus.database.toUpperCase()
    : isConnected
      ? 'UNKNOWN'
      : 'DISCONNECTED';

  const healthMetrics = [
    {
      label: 'Backend Health (/health)',
      value: isConnected ? 'CONNECTED' : 'DISCONNECTED',
      sub: systemStatus.apiBaseUrl,
      tone: isConnected ? 'text-status-operational' : 'text-severity-medium',
    },
    {
      label: `${dbLabel} Connectivity`,
      value: dbStatusLabel,
      sub:
        systemStatus.latencyMs !== null
          ? `/health latency ${systemStatus.latencyMs} ms`
          : `Last checked ${systemStatus.lastChecked}`,
      tone:
        dbStatusLabel === 'CONNECTED'
          ? 'text-status-operational'
          : isConnected
            ? 'text-severity-high'
            : 'text-severity-medium',
    },
    {
      label: 'Last Successful Sync',
      value: syncDisplay,
      sub: `Last health probe: ${systemStatus.lastChecked}`,
      tone: syncStamp ? 'text-primary' : 'text-text-muted',
    },
    {
      label: 'Active Backend Endpoints',
      value: `${activeEndpointCount} / ${resolvedEndpoints.length}`,
      sub:
        systemStatus.dataOrigin === 'backend'
          ? systemStatus.ml
            ? `ML: ${systemStatus.ml.model_version} · AI: ${systemStatus.ai?.configured ? systemStatus.ai.model : 'Local Synthesis'}`
            : 'Hybrid investigation API ready'
          : 'No backend data is available',
      tone: isConnected ? 'text-primary' : 'text-text-muted',
    },
  ];

  const visibleError = apiError || (!isConnected ? systemStatus.error : null);

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
            SYSTEM / MONITORING & BACKEND STATUS
          </span>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            System & Monitoring Health
          </h1>
          <p className="text-[14px] text-text-secondary">
            Live FastAPI /health telemetry, {dbLabel} connectivity, endpoint availability, and capability state breakdown.
          </p>
        </div>
        <button
          type="button"
          disabled={isLoading}
          onClick={onRefreshHealth}
          className={`flex items-center gap-1.5 px-3 py-2 rounded-lg font-mono text-[11px] font-semibold transition-colors self-start ${
            isLoading
              ? 'bg-surface-container text-text-muted cursor-wait'
              : 'bg-primary text-on-primary hover:bg-secondary'
          }`}
        >
          <span className={`material-symbols-outlined text-[16px] ${isLoading ? 'animate-spin' : ''}`}>
            sync
          </span>
          <span>{isLoading ? 'Checking /health...' : 'Check /health'}</span>
        </button>
      </div>

      {visibleError && (
        <div
          role="alert"
          className="p-3.5 rounded-lg bg-severity-critical/10 border border-severity-critical/30 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
        >
          <div className="flex items-center gap-2 min-w-0">
            <span className="material-symbols-outlined text-severity-critical text-[18px] shrink-0">
              error
            </span>
            <span className="font-mono text-[11px] text-severity-critical truncate">
              Backend status notice: {visibleError}
            </span>
          </div>
          <button
            type="button"
            disabled={isLoading}
            onClick={onRefreshHealth}
            className="px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold self-start sm:self-auto shrink-0"
          >
            Retry Health Probe
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {healthMetrics.map((m) => (
          <div
            key={m.label}
            className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-2"
          >
            <span className="font-mono text-[11px] text-text-muted uppercase">{m.label}</span>
            <span className={`font-mono text-[20px] font-bold tabular-nums break-words ${m.tone}`}>
              {m.value}
            </span>
            <span className="text-[12px] text-text-secondary truncate" title={m.sub}>
              {m.sub}
            </span>
          </div>
        ))}
      </div>

      {capabilities.length > 0 && (
        <CapabilityStatusPanel
          capabilities={capabilities}
          isLoading={isLoading}
          onRefresh={onRefreshHealth}
          lastSynced={syncStamp ? systemStatus.lastChecked : null}
        />
      )}

      {/* Endpoint & Feature Availability Table */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h2 className="text-[16px] font-semibold text-text-primary">
            Backend Endpoint Matrix
          </h2>
          <span className="font-mono text-[11px] text-text-muted">
            Verified against active FastAPI responses
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {resolvedEndpoints.map((ep) => {
            const badgeClass =
              ep.status === 'connected'
                ? 'bg-status-operational/15 text-status-operational'
                : ep.status === 'disconnected'
                  ? 'bg-severity-medium/15 text-severity-medium'
                  : 'bg-severity-critical/15 text-severity-critical';
            return (
              <div
                key={`${ep.method}-${ep.endpoint}`}
                className="p-3.5 rounded-lg bg-surface-container-low border border-border-subtle/60 flex items-center justify-between gap-3"
              >
                <div className="flex flex-col min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="px-1.5 py-0.5 rounded bg-surface-container font-mono text-[10px] font-semibold text-primary shrink-0">
                      {ep.method}
                    </span>
                    <span className="font-mono text-[12px] font-semibold text-text-primary truncate">
                      {ep.endpoint}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-text-muted truncate mt-1" title={ep.detail}>
                    {ep.detail}
                  </span>
                </div>
                <span
                  className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold uppercase shrink-0 ${badgeClass}`}
                >
                  {ep.status}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Monitoring Component States */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
        <h2 className="text-[16px] font-semibold text-text-primary">
          Monitoring Component States
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {systemStatus.tools.map((tool) => {
            const badgeClass =
              tool.status === 'connected'
                ? 'bg-status-operational/15 text-status-operational'
                : tool.status === 'disconnected'
                  ? 'bg-severity-medium/15 text-severity-medium'
                  : 'bg-severity-critical/15 text-severity-critical';
            return (
              <div
                key={tool.name}
                className="p-3.5 rounded-lg bg-surface-container-low flex items-center justify-between gap-3"
              >
                <div className="flex flex-col min-w-0">
                  <span className="text-[13px] font-semibold text-text-primary truncate">
                    {tool.name}
                  </span>
                  <span className="font-mono text-[11px] text-text-muted truncate" title={tool.detail}>
                    {tool.detail}
                  </span>
                </div>
                <span
                  className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold uppercase shrink-0 ${badgeClass}`}
                >
                  {tool.status}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Benchmark Comparison, Adversarial Robustness, Scenario Replay & Tiered Response */}
      <ResilienceBenchmarkPanel
        systemStatus={systemStatus}
        canMutate={canMutate}
        onToast={onToast}
      />
    </div>
  );
};

interface AuditTrailProps {
  entries: AuditEntry[];
  dataOrigin: DataOrigin;
  databaseBackend?: string;
  authSupported?: boolean;
  isAuthenticated?: boolean;
  canReadAudit?: boolean;
  auditError?: string | null;
  onRetry?: () => void;
  onOpenAuth?: () => void;
}

export const AuditTrailView: React.FC<AuditTrailProps> = ({
  entries,
  dataOrigin,
  databaseBackend,
  authSupported = false,
  isAuthenticated = false,
  canReadAudit = false,
  auditError = null,
  onRetry,
  onOpenAuth,
}) => {
  const [query, setQuery] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState<'all' | 'SUCCESS' | 'QUEUED' | 'FLAGGED'>('all');
  const dbLabel = formatDatabaseLabel(databaseBackend);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((entry) => {
      if (outcomeFilter !== 'all' && entry.outcome !== outcomeFilter) return false;
      if (!q) return true;
      return (
        entry.id.toLowerCase().includes(q) ||
        entry.actor.toLowerCase().includes(q) ||
        entry.action.toLowerCase().includes(q) ||
        entry.target.toLowerCase().includes(q) ||
        entry.hash.toLowerCase().includes(q)
      );
    });
  }, [entries, query, outcomeFilter]);

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
              OPERATIONS / HASH-CHAINED AUDIT LEDGER
            </span>
            <span
              className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold uppercase ${
                dataOrigin === 'backend' && authSupported && canReadAudit
                  ? 'bg-status-operational/15 text-status-operational'
                  : 'bg-severity-medium/15 text-severity-medium'
              }`}
            >
              {dataOrigin === 'backend'
                ? !authSupported
                  ? 'Session Ledger (/api/audit Unavailable)'
                  : canReadAudit
                    ? 'Live Persistent /api/audit Ledger'
                    : isAuthenticated
                      ? 'Analyst/Admin Role Required'
                      : 'Sign In to Load Persistent /api/audit'
                : 'No Live Audit Records'}
            </span>
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            Audit Trail
          </h1>
          <p className="text-[14px] text-text-secondary">
            {dataOrigin === 'backend'
              ? !authSupported
                ? 'Active FastAPI backend does not mount /api/audit or /api/auth.'
                : canReadAudit
                  ? `Cryptographically hash-chained audit ledger persisted in ${dbLabel} via FastAPI /api/audit.`
                  : 'Sign in with an Analyst or Admin account to read persistent /api/audit records.'
              : 'No persisted audit records are available while the backend is disconnected.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            aria-label="Filter audit entries"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search actor, action, target..."
            className="px-3 py-2 rounded-lg bg-surface-card text-[12px] text-text-primary placeholder:text-text-muted border border-border-subtle focus:outline-none focus:border-primary w-full sm:w-60"
          />
          <select
            aria-label="Filter audit outcome"
            value={outcomeFilter}
            onChange={(e) =>
              setOutcomeFilter(e.target.value as 'all' | 'SUCCESS' | 'QUEUED' | 'FLAGGED')
            }
            className="px-2.5 py-2 rounded-lg bg-surface-card text-[12px] text-text-primary border border-border-subtle focus:outline-none focus:border-primary"
          >
            <option value="all">All Outcomes</option>
            <option value="SUCCESS">Success</option>
            <option value="QUEUED">Queued</option>
            <option value="FLAGGED">Flagged</option>
          </select>
          {dataOrigin === 'backend' && authSupported && !isAuthenticated && onOpenAuth && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="px-3 py-2 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
            >
              Sign In
            </button>
          )}
        </div>
      </div>

      {auditError && (
        <div
          role="alert"
          className="p-3 rounded-lg bg-severity-critical/10 border border-severity-critical/30 flex items-center justify-between gap-2 font-mono text-[11px] text-severity-critical"
        >
          <span>Unable to load /api/audit: {auditError}</span>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="px-2.5 py-1 rounded bg-surface-container text-text-primary hover:bg-surface-hover font-semibold shrink-0"
            >
              Retry
            </button>
          )}
        </div>
      )}

      <div className="rounded-xl bg-surface-card overflow-hidden border border-border-subtle/60">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[12px]">
            <thead>
              <tr className="bg-surface-container-low font-mono text-[11px] text-text-muted uppercase">
                <th className="py-3 px-4">Audit ID</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-4">Action Recorded</th>
                <th className="py-3 px-4">Target</th>
                <th className="py-3 px-4">Outcome</th>
                <th className="py-3 px-4">Signature</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle/50 font-mono text-[11px]">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 px-4 text-center text-text-muted">
                    {entries.length === 0
                      ? canReadAudit
                        ? 'No audit records returned by /api/audit.'
                        : 'Sign in as Analyst or Admin while connected to inspect /api/audit records.'
                      : 'No audit entries match the active search or outcome filter.'}
                  </td>
                </tr>
              ) : (
                filtered.map((entry) => (
                  <tr key={entry.id} className="hover:bg-surface-hover/50">
                    <td className="py-3 px-4 text-primary font-semibold whitespace-nowrap">{entry.id}</td>
                    <td className="py-3 px-4 text-text-muted tabular-nums whitespace-nowrap">{entry.timestamp}</td>
                    <td className="py-3 px-4 text-text-primary whitespace-nowrap">{entry.actor}</td>
                    <td className="py-3 px-4 font-sans text-[12px] text-text-primary">
                      {entry.action}
                    </td>
                    <td className="py-3 px-4 text-secondary whitespace-nowrap">{entry.target}</td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          entry.outcome === 'SUCCESS'
                            ? 'bg-severity-low/15 text-severity-low'
                            : entry.outcome === 'FLAGGED'
                              ? 'bg-severity-high/15 text-severity-high'
                              : 'bg-secondary/15 text-secondary'
                        }`}
                      >
                        {entry.outcome}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-text-muted whitespace-nowrap">{entry.hash}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

interface SettingsViewProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  autoRefresh: boolean;
  onToggleAutoRefresh: () => void;
  systemStatus: SystemStatus;
  isLoading?: boolean;
  apiBaseUrl: string;
  onSaveApiBaseUrl: (url: string) => void;
  onTestHealth: () => void;
  authSession?: AuthSession | null;
  authStatus?: AuthStatus | null;
  authSupported?: boolean;
  rbac?: RbacPermissions;
  mlSupported?: boolean;
  mlTraining?: boolean;
  onOpenAuth?: () => void;
  onTrainMlModel?: () => void;
  onToast: (msg: string, tone?: 'primary' | 'warning' | 'critical' | 'info') => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  theme,
  onToggleTheme,
  autoRefresh,
  onToggleAutoRefresh,
  systemStatus,
  isLoading = false,
  apiBaseUrl,
  onSaveApiBaseUrl,
  onTestHealth,
  authSession = null,
  authStatus = null,
  authSupported = false,
  rbac,
  mlSupported = false,
  mlTraining = false,
  onOpenAuth,
  onTrainMlModel,
  onToast,
}) => {
  const [dualAuth, setDualAuth] = useState(true);
  const [threshold, setThreshold] = useState(80);
  const [urlInput, setUrlInput] = useState(apiBaseUrl);
  const dbLabel = formatDatabaseLabel(systemStatus.databaseBackend);
  const canTrainMl = Boolean(rbac?.canTrainMl);

  useEffect(() => {
    setUrlInput(apiBaseUrl);
  }, [apiBaseUrl]);

  const permissionItems = [
    { label: 'Alert triage & incident notes', allowed: Boolean(rbac?.canAnalystMutate), req: 'Analyst / Admin' },
    { label: 'Read /api/audit & /api/soar/queue', allowed: Boolean(rbac?.canReadAudit), req: 'Analyst / Admin' },
    { label: 'Run benchmarks & attack scenarios', allowed: Boolean(rbac?.canRunBenchmarks), req: 'Analyst / Admin' },
    { label: 'SOAR approve, reject & rollback', allowed: Boolean(rbac?.canApproveOrRejectSoar), req: 'Admin only' },
    { label: 'Retrain IsolationForest ML model', allowed: canTrainMl, req: 'Admin only' },
  ];

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1200px] mx-auto w-full">
      <div>
        <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
          SYSTEM / WORKSPACE CONFIGURATION
        </span>
        <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
          SOC Settings
        </h1>
        <p className="text-[14px] text-text-secondary">
          Configure local display preferences and FastAPI backend endpoint (VITE_API_BASE_URL). Workspace toggles apply locally in your browser without exposing API credentials.
        </p>
      </div>

      <div className="rounded-xl bg-surface-card p-5 flex flex-col gap-4 border border-border-subtle/70">
        <div className="flex items-center justify-between gap-4 py-2 border-b border-border-subtle/50">
          <div>
            <h2 className="text-[14px] font-semibold text-text-primary">
              Display Contrast Mode
            </h2>
            <p className="text-[12px] text-text-secondary">
              Switch between low-glare Dark SOC mode and High-Contrast Light mode for brightly lit operations floors.
            </p>
          </div>
          <button
            type="button"
            onClick={onToggleTheme}
            className="px-3 py-1.5 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover font-mono text-[11px] font-semibold text-primary transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            <span className="material-symbols-outlined text-[15px]">
              {theme === 'dark' ? 'dark_mode' : 'light_mode'}
            </span>
            <span>{theme === 'dark' ? 'DARK SOC' : 'HIGH-CONTRAST LIGHT'}</span>
          </button>
        </div>

        <div className="flex flex-col gap-2 py-2 border-b border-border-subtle/50">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h2 className="text-[14px] font-semibold text-text-primary">
                FastAPI Backend Base URL (VITE_API_BASE_URL)
              </h2>
              <p className="text-[12px] text-text-secondary">
                Current state: <strong className="uppercase">{systemStatus.connectionState}</strong> ·{' '}
                {systemStatus.connectionState === 'connected' ? `${dbLabel} · ` : ''}
                {systemStatus.message}
              </p>
              {systemStatus.error && (
                <p className="font-mono text-[11px] text-severity-medium mt-0.5">
                  Last probe error: {systemStatus.error}
                </p>
              )}
            </div>
            <button
              type="button"
              disabled={isLoading}
              onClick={onTestHealth}
              className="px-3 py-1.5 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover font-mono text-[11px] font-semibold text-primary whitespace-nowrap self-start disabled:opacity-60"
            >
              {isLoading ? 'Testing /health...' : 'Test GET /health'}
            </button>
          </div>
          <div className="flex flex-col sm:flex-row gap-2 mt-1">
            <input
              type="url"
              aria-label="FastAPI Backend Base URL"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://your-fastapi-backend.onrender.com"
              className="flex-1 px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
            />
            <button
              type="button"
              disabled={isLoading}
              onClick={() => {
                const trimmed = urlInput.trim();
                if (!trimmed) {
                  onSaveApiBaseUrl('');
                  return;
                }
                try {
                  const parsed = new URL(trimmed);
                  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
                    onToast('Backend URL must use http:// or https:// protocol.', 'warning');
                    return;
                  }
                  onSaveApiBaseUrl(trimmed);
                } catch {
                  onToast('Invalid FastAPI backend URL. Enter a valid http:// or https:// URL.', 'warning');
                }
              }}
              className="px-4 py-2 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors whitespace-nowrap disabled:opacity-60"
            >
              Apply & Probe Backend
            </button>
            {urlInput.trim().length > 0 && (
              <button
                type="button"
                disabled={isLoading}
                onClick={() => {
                  setUrlInput('');
                  onSaveApiBaseUrl('');
                }}
                className="px-3 py-2 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary font-mono text-[11px] transition-colors whitespace-nowrap disabled:opacity-60"
              >
                Clear Backend URL
              </button>
            )}
          </div>
        </div>

        <div className="flex items-center justify-between gap-4 py-2 border-b border-border-subtle/50">
          <div>
            <h2 className="text-[14px] font-semibold text-text-primary">
              Real-Time SSE &amp; Polling Fallback
            </h2>
            <p className="text-[12px] text-text-secondary">
              Connects to GET /api/stream (SSE) with automatic 10s polling fallback when unavailable.
            </p>
          </div>
          <button
            type="button"
            onClick={onToggleAutoRefresh}
            className={`px-3 py-1.5 rounded-lg font-mono text-[11px] font-semibold transition-colors whitespace-nowrap ${
              autoRefresh
                ? 'bg-primary text-on-primary'
                : 'bg-surface-container text-text-secondary'
            }`}
          >
            {autoRefresh ? 'ACTIVE' : 'PAUSED'}
          </button>
        </div>

        <div className="flex items-center justify-between gap-4 py-2 border-b border-border-subtle/50">
          <div>
            <h2 className="text-[14px] font-semibold text-text-primary">
              Human-in-the-Loop SOAR Safety Gate
            </h2>
            <p className="text-[12px] text-text-secondary">
              Require explicit confirmation modal for high-risk approvals, live execution, and rollback operations.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setDualAuth((d) => !d);
              onToast('Local safety preference updated.', 'info');
            }}
            className={`px-3 py-1.5 rounded-lg font-mono text-[11px] font-semibold transition-colors whitespace-nowrap ${
              dualAuth ? 'bg-primary text-on-primary' : 'bg-surface-container text-text-secondary'
            }`}
          >
            {dualAuth ? 'ENFORCED' : 'STANDARD'}
          </button>
        </div>

        <div className="flex flex-col gap-2 py-2 border-b border-border-subtle/50">
          <div className="flex items-center justify-between">
            <span className="text-[14px] font-semibold text-text-primary">
              Statistical Anomaly Review Threshold
            </span>
            <span className="font-mono text-[12px] text-primary font-bold tabular-nums">
              {threshold} / 100
            </span>
          </div>
          <input
            type="range"
            aria-label="Statistical Anomaly Review Threshold"
            min={50}
            max={95}
            value={threshold}
            onChange={(e) => setThreshold(Number(e.target.value))}
            className="accent-primary cursor-pointer"
          />
        </div>

        <div className="flex flex-col gap-3 py-2">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="text-[14px] font-semibold text-text-primary">
                RBAC Analyst Session &amp; IsolationForest ML Controls
              </h2>
              <p className="text-[12px] text-text-secondary">
                {systemStatus.connectionState === 'connected'
                  ? !authSupported
                    ? `FastAPI backend connected, but /api/auth and /api/ml/train are unavailable on this deployment${mlSupported && systemStatus.ml ? ` (ML model: ${systemStatus.ml.model_version})` : ''}.`
                    : authSession
                      ? `Signed in as ${authSession.user.display_name} (${authSession.user.role.toUpperCase()}). Model: ${systemStatus.ml?.model_version ?? 'unavailable'}.`
                      : authStatus?.bootstrap_required
                        ? 'Backend ready — bootstrap the first Admin account to unlock authenticated mutations & ML training.'
                        : 'Sign in with an Analyst or Admin account to enable write actions and ML model retraining.'
                  : 'Connect to a live FastAPI backend above to manage RBAC sessions and IsolationForest training.'}
              </p>
            </div>
            <div className="flex items-center gap-2 flex-wrap shrink-0">
              {onOpenAuth && (
                <button
                  type="button"
                  disabled={!authSupported}
                  onClick={onOpenAuth}
                  className="px-3 py-1.5 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover font-mono text-[11px] font-semibold text-primary transition-colors disabled:opacity-50"
                >
                  {systemStatus.connectionState === 'connected' && !authSupported
                    ? 'Auth Unavailable (404)'
                    : authSession
                      ? `${authSession.user.username} (${authSession.user.role})`
                      : authStatus?.bootstrap_required
                        ? 'Setup Admin Account'
                        : 'Sign In'}
                </button>
              )}
              {onTrainMlModel && (
                <button
                  type="button"
                  disabled={
                    mlTraining ||
                    systemStatus.connectionState !== 'connected' ||
                    !authSupported ||
                    !mlSupported ||
                    !canTrainMl
                  }
                  onClick={onTrainMlModel}
                  title={
                    !authSupported || !mlSupported
                      ? 'Backend /api/auth or /api/ml/train endpoint not mounted'
                      : !canTrainMl
                        ? 'Admin role required to retrain IsolationForest'
                        : 'Train scikit-learn IsolationForest baseline model on backend telemetry'
                  }
                  className="px-3 py-1.5 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors disabled:opacity-50"
                >
                  {systemStatus.connectionState === 'connected' && (!authSupported || !mlSupported)
                    ? 'ML Training Unavailable'
                    : mlTraining
                      ? 'Training IsolationForest...'
                      : 'Train IsolationForest Model'}
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 pt-1">
            {permissionItems.map((perm) => (
              <div
                key={perm.label}
                className="p-2.5 rounded-lg bg-surface-container-low border border-border-subtle/50 flex items-center justify-between gap-2 font-mono text-[10px]"
              >
                <div className="min-w-0">
                  <div className="text-text-primary truncate">{perm.label}</div>
                  <div className="text-text-muted">{perm.req}</div>
                </div>
                <span
                  className={`px-1.5 py-0.5 rounded font-semibold uppercase shrink-0 ${
                    perm.allowed
                      ? 'bg-status-operational/15 text-status-operational'
                      : 'bg-surface-container text-text-muted'
                  }`}
                >
                  {perm.allowed ? 'Allowed' : 'Locked'}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
