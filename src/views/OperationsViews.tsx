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
  filterAlertsByTimeRange,
  formatDatabaseLabel,
  formatDisplayTimestamp,
} from '../utils/socAnalytics';
import { getSeverityGuide, partitionResponseQueue } from '../utils/uxHelpers';
import {
  buildBackendAuthCapabilities,
  parseTokenExpiryDisplay,
  ROLE_CATALOG,
} from '../utils/authHelpers';
import { fetchSoarConfigApi, fetchSoarTiersApi } from '../services/trailguardApi';
import {
  AdminUserProvisionPanel,
  CreateUserOutcome,
} from '../components/AdminUserProvisionPanel';
import { AgentFleetPanel } from '../components/AgentFleetPanel';
import { AuthModalView } from '../components/AuthModal';
import { CapabilityStatusPanel } from '../components/CapabilityStatusPanel';
import { ConfirmActionModal } from '../components/ConfirmActionModal';
import { RestrictedFilesPanel } from '../components/RestrictedFilesPanel';
import { ResilienceBenchmarkPanel } from '../components/ResilienceBenchmarkPanel';
import { UserRole } from '../types/soc';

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

  const { pendingApproval, highImpactTier2, actionHistory } = useMemo(
    () => partitionResponseQueue(queue),
    [queue]
  );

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

  const renderQueueTable = (items: ResponseQueueItem[], emptyMessage: string) => (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-[13px] min-w-[760px]">
        <thead>
          <tr className="bg-surface-container-low text-[12px] font-medium text-text-secondary">
            <th className="py-3 px-4">Action</th>
            <th className="py-3 px-4">Target</th>
            <th className="py-3 px-4">Mode / risk</th>
            <th className="py-3 px-4">Requested / source</th>
            <th className="py-3 px-4">Status</th>
            <th className="py-3 px-4">Time</th>
            <th className="py-3 px-4 text-right">Options</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border-subtle/50">
          {items.length === 0 ? (
            <tr>
              <td colSpan={7} className="py-8 px-4 text-center text-[13px] text-text-muted">
                {emptyMessage}
              </td>
            </tr>
          ) : (
            items.map((item) => {
              const isBusy = actionInFlightId === item.id;
              const isPending = item.status === 'PENDING BACKEND SOAR';
              const statusText = item.rolledBackAt
                ? 'Rolled back'
                : item.status === 'EXECUTED'
                  ? 'Executed'
                  : item.status === 'APPROVED DRY-RUN'
                    ? 'Approved (dry-run)'
                    : item.status === 'REJECTED'
                      ? 'Rejected'
                      : 'Awaiting Admin approval';

              return (
                <tr key={item.id} className="hover:bg-surface-hover/60 transition-colors">
                  <td className="py-3 px-4">
                    <div className="font-medium text-text-primary">{item.action}</div>
                    <div className="text-[11px] font-mono text-text-muted mt-0.5">{item.id}</div>
                    {item.executionDetail && (
                      <div
                        className="text-[12px] text-text-secondary mt-0.5 max-w-[320px] truncate"
                        title={item.executionDetail}
                      >
                        {item.executionDetail}
                      </div>
                    )}
                  </td>
                  <td className="py-3 px-4 font-mono text-[12px] text-text-primary whitespace-nowrap">
                    {item.target}
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <div
                      className={`text-[12px] font-semibold ${
                        item.risk === 'HIGH' ? 'text-severity-critical' : 'text-severity-medium'
                      }`}
                    >
                      {item.risk === 'HIGH' ? 'High impact' : 'Medium impact'}
                    </div>
                    <div className="text-[11px] text-text-muted">
                      {isLiveMode ? 'Live mode' : 'Dry-run mode'}
                    </div>
                  </td>
                  <td className="py-3 px-4 text-[12px] text-text-secondary whitespace-nowrap">
                    <div>{item.sourceRef}</div>
                    {item.reviewedBy && (
                      <div className="text-[11px] text-text-muted">Reviewed by {item.reviewedBy}</div>
                    )}
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <span
                      className={`text-[12px] font-semibold ${
                        item.rolledBackAt
                          ? 'text-severity-medium'
                          : item.status === 'EXECUTED' || item.status === 'APPROVED DRY-RUN'
                            ? 'text-status-operational'
                            : item.status === 'REJECTED'
                              ? 'text-text-muted'
                              : 'text-severity-high'
                      }`}
                    >
                      {statusText}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-[12px] text-text-muted whitespace-nowrap tabular-nums">
                    {item.rolledBackAt || item.timestamp}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    {isPending ? (
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={!canApproveOrReject || Boolean(actionInFlightId)}
                          title={
                            !canApproveOrReject
                              ? 'Admin role required to approve containment actions'
                              : isLiveMode
                                ? 'Requires secondary confirmation before sending live command'
                                : 'Approve proposal in dry-run mode'
                          }
                          onClick={() => requestApprove(item)}
                          className={`px-3 py-1.5 rounded-lg text-[12px] font-semibold transition-colors ${
                            !canApproveOrReject || Boolean(actionInFlightId)
                              ? 'bg-surface-container text-text-muted opacity-55 cursor-not-allowed'
                              : 'bg-primary text-on-primary hover:bg-secondary'
                          }`}
                        >
                          {isBusy
                            ? 'Processing...'
                            : !canApproveOrReject
                              ? 'Admin only'
                              : isLiveMode
                                ? 'Approve & run'
                                : 'Approve (dry-run)'}
                        </button>
                        <button
                          type="button"
                          disabled={!canApproveOrReject || Boolean(actionInFlightId)}
                          onClick={() => void executeReject(item)}
                          className={`px-3 py-1.5 rounded-lg text-[12px] transition-colors ${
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
                        onClick={() => requestRollback(item)}
                        className="px-3 py-1.5 rounded-lg text-[12px] font-semibold bg-severity-medium/15 text-severity-medium hover:bg-severity-medium/25 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                      >
                        {isBusy ? 'Rolling back...' : canRollback ? 'Undo / rollback' : 'Admin only'}
                      </button>
                    ) : (
                      <span className="text-[12px] text-text-muted">
                        {item.rolledBackBy ? `Undone by ${item.rolledBackBy}` : 'Recorded'}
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
  );

  return (
    <div className="px-4 sm:px-6 py-5 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-[28px] sm:text-[32px] leading-[36px] sm:leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            Response Queue
          </h1>
          <p className="text-[14px] text-text-secondary max-w-2xl">
            Low-risk automatic actions (Tier 1) run separately from high-impact containment
            actions (Tier 2), which always require Admin review and confirmation.
          </p>
        </div>
        <span
          className={`text-[12px] font-semibold self-start sm:self-end whitespace-nowrap ${
            isBackendConnected && soarSupported
              ? !rbac?.isAuthenticated
                ? 'text-severity-medium'
                : isLiveMode
                  ? 'text-severity-high'
                  : 'text-status-operational'
              : 'text-severity-medium'
          }`}
        >
          {isBackendConnected
            ? !soarSupported
              ? 'Response service unavailable (404)'
              : !rbac?.isAuthenticated
                ? 'Sign in required'
                : isLiveMode
                  ? 'Mode: Live active response'
                  : 'Mode: Safe dry-run (no host changes)'
            : 'Backend disconnected'}
        </span>
      </div>

      {/* Enforcement summary */}
      {isBackendConnected && soarSupported && arConfig && (
        <div className="p-3.5 rounded-xl bg-surface-card border border-border-subtle/70 flex flex-col lg:flex-row lg:items-center justify-between gap-2 text-[12px]">
          <div className="text-text-secondary">
            <strong className="text-text-primary">
              {isLiveMode ? 'Live mode (Wazuh API)' : 'Dry-run mode (no host changes)'}
            </strong>
            {' · '}
            Allowlists: {arConfig.allowlist_counts.ips} IPs, {arConfig.allowlist_counts.users} users,{' '}
            {arConfig.allowlist_counts.hosts} hosts
            {' · '}
            Private LAN block: {arConfig.allow_private_ip_block ? 'allowed' : 'blocked'}
          </div>
          <span className="text-text-muted shrink-0">
            {canApproveOrReject
              ? 'Admin permissions active'
              : isAnalystReadOnlyReview
                ? 'Analyst view: read queue only (Admin approves)'
                : 'Permissions enforced by backend'}
          </span>
        </div>
      )}

      {isBackendConnected && !soarSupported && (
        <div className="p-3.5 rounded-xl bg-surface-card border border-severity-critical/30 flex items-center gap-2.5 text-[13px] text-text-secondary">
          <span className="material-symbols-outlined text-severity-critical text-[20px] shrink-0">
            link_off
          </span>
          <span>
            The connected backend does not expose response queue endpoints (/api/soar/*). Actions
            remain disabled.
          </span>
        </div>
      )}

      {isBackendConnected && soarSupported && !rbac?.canReadSoar && (
        <div className="p-3.5 rounded-xl bg-surface-card border border-severity-medium/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-[13px]">
          <div className="flex items-center gap-2.5 text-text-secondary">
            <span className="material-symbols-outlined text-severity-medium text-[20px] shrink-0">
              lock
            </span>
            <span>
              {authSupported
                ? 'Sign in with an Analyst or Admin account to view queued actions. Admin permission is required to approve, reject, or roll back.'
                : 'Authentication is required, but /api/auth is not active on this backend.'}
            </span>
          </div>
          {authSupported && onOpenAuth && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="px-3.5 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors self-start sm:self-auto shrink-0"
            >
              Sign in
            </button>
          )}
        </div>
      )}

      {isAnalystReadOnlyReview && (
        <div
          role="status"
          className="p-3.5 rounded-xl bg-surface-card border border-primary/30 flex items-center gap-2.5 text-[13px] text-text-secondary"
        >
          <span className="material-symbols-outlined text-primary text-[20px] shrink-0">
            admin_panel_settings
          </span>
          <span>
            Signed in as <strong className="text-text-primary">Analyst</strong>. You can review
            proposed actions and stage requests from Alerts or Incidents. An{' '}
            <strong className="text-text-primary">Admin</strong> must approve, reject, or roll back
            actions.
          </span>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          className="p-3 rounded-xl bg-severity-critical/10 border border-severity-critical/30 flex items-center justify-between gap-2 text-[13px] text-severity-critical"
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

      {/* Quick 4-Section Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-3.5 rounded-xl bg-surface-card border border-border-subtle/70">
          <div className="text-[12px] text-text-secondary">Pending approval</div>
          <div className="text-[24px] font-bold text-severity-high tabular-nums mt-0.5">
            {pendingApproval.length}
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-surface-card border border-border-subtle/70">
          <div className="text-[12px] text-text-secondary">Automatic actions (Tier 1)</div>
          <div className="text-[24px] font-bold text-primary tabular-nums mt-0.5">
            {tierSummary ? tierSummary.tier1_total_executed : 0}
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-surface-card border border-border-subtle/70">
          <div className="text-[12px] text-text-secondary">High-impact actions (Tier 2)</div>
          <div className="text-[24px] font-bold text-severity-critical tabular-nums mt-0.5">
            {highImpactTier2.length}
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-surface-card border border-border-subtle/70">
          <div className="text-[12px] text-text-secondary">Action history</div>
          <div className="text-[24px] font-bold text-text-primary tabular-nums mt-0.5">
            {actionHistory.length}
          </div>
        </div>
      </div>

      {/* Section 1: Pending Approval */}
      <section className="rounded-xl bg-surface-card overflow-hidden border border-border-subtle/70">
        <div className="p-4 border-b border-border-subtle/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-[16px] font-semibold text-text-primary">1. Pending approval</h2>
            <p className="text-[12px] text-text-secondary">
              Proposed actions waiting for an Admin to approve or reject.
            </p>
          </div>
          <span className="text-[12px] text-text-muted tabular-nums shrink-0">
            {pendingApproval.length} waiting
          </span>
        </div>
        {renderQueueTable(
          pendingApproval,
          canReadQueue
            ? 'No actions are currently waiting for approval.'
            : 'Sign in as Analyst or Admin while connected to view pending approvals.'
        )}
      </section>

      {/* Section 2: Automatic Actions (Tier 1) */}
      <section className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-[16px] font-semibold text-text-primary">
              2. Automatic actions (Tier 1)
            </h2>
            <p className="text-[12px] text-text-secondary">
              Low-risk, non-disruptive actions executed automatically (watchlists, logging
              escalation, tagging).
            </p>
          </div>
          {tierSummary && (
            <span className="text-[12px] text-primary font-medium tabular-nums shrink-0">
              {tierSummary.tier1_total_executed} executed · {tierSummary.host_watchlists.length}{' '}
              watched hosts
            </span>
          )}
        </div>

        {!isBackendConnected || !soarSupported ? (
          <div className="p-3.5 rounded-lg bg-surface-container-low text-[13px] text-text-muted">
            Connect to the backend to load automatic Tier 1 actions.
          </div>
        ) : !tierSummary || tierSummary.recent_tier1_actions.length === 0 ? (
          <div className="p-3.5 rounded-lg bg-surface-container-low text-[13px] text-text-muted">
            No automatic Tier 1 actions recorded yet.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {tierSummary.recent_tier1_actions.slice(0, 6).map((act) => (
              <div
                key={act.auto_id}
                className="p-3.5 rounded-lg bg-surface-container-low border border-border-subtle/50 flex flex-col gap-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] text-primary font-semibold">{act.action_type}</span>
                  <span className="text-[11px] text-text-muted tabular-nums">{act.executed_at}</span>
                </div>
                <span className="font-mono text-[12px] text-text-primary truncate">{act.target}</span>
                <span className="text-[12px] text-text-secondary line-clamp-2">{act.detail}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Section 3: High-Impact Actions (Tier 2) */}
      <section className="rounded-xl bg-surface-card overflow-hidden border border-border-subtle/70">
        <div className="p-4 border-b border-border-subtle/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-[16px] font-semibold text-text-primary">
              3. High-impact actions (Tier 2)
            </h2>
            <p className="text-[12px] text-text-secondary">
              High-risk containment proposals (such as host isolation or IP blocking) that always
              show a 6-question safety confirmation before execution.
            </p>
          </div>
          <span className="text-[12px] text-severity-critical font-medium tabular-nums shrink-0">
            {highImpactTier2.length} high-impact pending
          </span>
        </div>
        {renderQueueTable(
          highImpactTier2,
          'No high-impact Tier 2 proposals are currently pending.'
        )}
      </section>

      {/* Section 4: Action History */}
      <section className="rounded-xl bg-surface-card overflow-hidden border border-border-subtle/70">
        <div className="p-4 border-b border-border-subtle/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-[16px] font-semibold text-text-primary">4. Action history</h2>
            <p className="text-[12px] text-text-secondary">
              Previously approved, executed, rejected, or rolled-back actions. Reversible actions
              can be undone by an Admin.
            </p>
          </div>
          <span className="text-[12px] text-text-muted tabular-nums shrink-0">
            {actionHistory.length} recorded
          </span>
        </div>
        {renderQueueTable(
          actionHistory,
          canReadQueue
            ? 'No completed or rejected actions recorded yet.'
            : 'Sign in as Analyst or Admin while connected to view action history.'
        )}
      </section>

      {/* 6-Question Safety Confirmation Modal */}
      <ConfirmActionModal
        open={Boolean(pendingConfirm)}
        title={
          pendingConfirm?.kind === 'rollback'
            ? 'Confirm rollback / undo'
            : isLiveMode
              ? 'Confirm live containment action'
              : 'Confirm high-impact dry-run approval'
        }
        operationLabel={pendingConfirm?.item.action ?? ''}
        target={pendingConfirm?.item.target ?? ''}
        modeLabel={
          pendingConfirm?.kind === 'rollback'
            ? isLiveMode
              ? 'Live rollback (Wazuh API)'
              : 'Dry-run rollback'
            : isLiveMode
              ? 'Live execution (Wazuh API)'
              : 'Dry-run (no host changes)'
        }
        reversibleLabel={
          pendingConfirm?.kind === 'rollback'
            ? 'This restores the previous state; re-applying requires a new proposal.'
            : 'Yes — Admins can undo this from Action History.'
        }
        requiredPermissionLabel="Admin role required"
        tone={isLiveMode || pendingConfirm?.kind === 'rollback' ? 'critical' : 'warning'}
        submitting={Boolean(actionInFlightId)}
        consequences={
          pendingConfirm?.kind === 'rollback'
            ? 'TrailGuard will send a rollback request to the backend and wait for confirmation before marking this action rolled back.'
            : isLiveMode
              ? 'This sends a live active-response command through the Wazuh Manager API targeting the asset above.'
              : 'Approving in dry-run mode records the decision in the audit ledger without changing live hosts or firewalls.'
        }
        confirmLabel={
          pendingConfirm?.kind === 'rollback'
            ? 'Confirm rollback'
            : isLiveMode
              ? 'Execute live action'
              : 'Approve dry-run'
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
  const [timeRange, setTimeRange] = useState<'all' | '1h' | '24h' | '7d'>('all');
  const [page, setPage] = useState(1);

  const sourceOptions = useMemo(() => {
    const set = new Set<string>();
    for (const a of alerts) {
      if (a.sourceTool && a.hasSourceTool !== false) set.add(a.sourceTool);
    }
    return Array.from(set).sort();
  }, [alerts]);

  const timeScoped = useMemo(() => {
    if (timeRange === 'all') return alerts;
    return filterAlertsByTimeRange(alerts, timeRange);
  }, [alerts, timeRange]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return timeScoped.filter((a) => {
      if (severityFilter !== 'all' && a.severity !== severityFilter) return false;
      if (sourceFilter !== 'all' && a.sourceTool !== sourceFilter) return false;
      if (!q) return true;
      return (
        a.id.toLowerCase().includes(q) ||
        a.event_id.toLowerCase().includes(q) ||
        a.event_type.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q) ||
        a.host.toLowerCase().includes(q) ||
        a.sourceTool.toLowerCase().includes(q) ||
        a.raw_reference.toLowerCase().includes(q)
      );
    });
  }, [timeScoped, query, severityFilter, sourceFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / LOG_PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageItems = filtered.slice((safePage - 1) * LOG_PAGE_SIZE, safePage * LOG_PAGE_SIZE);

  useEffect(() => {
    setPage(1);
  }, [query, severityFilter, sourceFilter, timeRange]);

  return (
    <div className="px-4 sm:px-6 py-5 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-[28px] sm:text-[32px] leading-[36px] sm:leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            Log Management
          </h1>
          <p className="text-[14px] text-text-secondary">
            Browse normalized event records in plain language. Expand any row to inspect the raw
            JSON payload.
          </p>
        </div>
        <span className="text-[12px] font-medium text-text-muted self-start lg:self-end">
          {dataOrigin === 'backend' ? 'Live backend log feed' : 'No live log feed connected'}
        </span>
      </div>

      {/* Filters */}
      <div className="p-3 bg-surface-card border border-border-subtle/70 rounded-xl flex flex-col md:flex-row gap-2.5 items-stretch md:items-center justify-between">
        <div className="relative flex-1 min-w-[220px]">
          <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-text-muted text-[18px]">
            search
          </span>
          <input
            type="text"
            aria-label="Filter telemetry logs"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search event, description, host, or source..."
            className="w-full pl-9 pr-3 py-2 min-h-[38px] rounded-lg bg-surface-container-low text-[13px] text-text-primary placeholder:text-text-muted focus:outline-none"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter logs by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
            className="px-3 py-2 min-h-[38px] rounded-lg bg-surface-container-low text-[12px] text-text-primary focus:outline-none"
          >
            <option value="all">Severity: All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            aria-label="Filter logs by source"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="px-3 py-2 min-h-[38px] rounded-lg bg-surface-container-low text-[12px] text-text-primary focus:outline-none"
          >
            <option value="all">Source: All</option>
            {sourceOptions.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter logs by time range"
            value={timeRange}
            onChange={(e) => setTimeRange(e.target.value as 'all' | '1h' | '24h' | '7d')}
            className="px-3 py-2 min-h-[38px] rounded-lg bg-surface-container-low text-[12px] text-text-primary focus:outline-none"
          >
            <option value="all">Time: All loaded</option>
            <option value="1h">Last 1 hour</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
          </select>
        </div>
      </div>

      {apiError && (dataOrigin === 'backend' || isAuthError) && (
        <div
          role="alert"
          className="p-3 rounded-xl bg-severity-critical/10 border border-severity-critical/30 flex flex-wrap items-center justify-between gap-3 text-[13px] text-severity-critical"
        >
          <span>Failed to load logs: {apiError}</span>
          <div className="flex items-center gap-2 shrink-0">
            {isAuthError && authSupported && onOpenAuth && (
              <button
                type="button"
                onClick={onOpenAuth}
                className="px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold"
              >
                Sign in
              </button>
            )}
            {onRetry && (
              <button
                type="button"
                onClick={onRetry}
                className="px-3 py-1.5 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover text-[12px] font-semibold"
              >
                Retry
              </button>
            )}
          </div>
        </div>
      )}

      {/* Readable Log Rows with expandable Raw JSON */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col gap-2.5">
        {isLoading ? (
          [0, 1, 2].map((i) => (
            <div key={i} className="h-16 rounded-lg bg-surface-container-low animate-pulse" />
          ))
        ) : pageItems.length === 0 ? (
          <div className="py-10 text-center text-[13px] text-text-muted">
            {alerts.length === 0
              ? 'No log records have been received from the backend yet.'
              : 'No logs match your current search and filter settings.'}
          </div>
        ) : (
          pageItems.map((a) => (
            <div
              key={a.event_id || a.id}
              className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono text-primary font-semibold tabular-nums">
                    {a.timestamp}
                  </span>
                  <span className={`font-semibold capitalize ${getSeverityGuide(a.severity).toneClass}`}>
                    {a.severity}
                  </span>
                  <span className="text-text-secondary">
                    {a.hasSourceTool === false ? 'Source not provided' : a.sourceTool}
                  </span>
                  <span className="text-text-muted">·</span>
                  <span className="font-mono text-text-primary">
                    {a.hasHost === false ? 'Host not provided' : a.host}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-text-muted">
                  Event {a.event_id}
                </span>
              </div>

              <div className="text-[13px] text-text-primary">
                <strong className="font-semibold">{a.event_type}:</strong>{' '}
                <span className="text-text-secondary">{a.description}</span>
              </div>

              <details className="rounded bg-surface-container-lowest border border-border-subtle/50">
                <summary className="cursor-pointer px-3 py-1.5 text-[12px] font-medium text-text-secondary hover:text-text-primary select-none">
                  View raw JSON
                </summary>
                <pre className="px-3 pb-3 pt-1 font-mono text-[11px] text-text-secondary overflow-x-auto max-h-56 whitespace-pre-wrap break-all">
                  {JSON.stringify({ event_id: a.event_id, id: a.id, ...a.rawPayload }, null, 2)}
                </pre>
              </details>
            </div>
          ))
        )}
      </div>

      {filtered.length > LOG_PAGE_SIZE && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[12px] text-text-secondary">
          <span className="tabular-nums">
            Showing {(safePage - 1) * LOG_PAGE_SIZE + 1}–
            {Math.min(safePage * LOG_PAGE_SIZE, filtered.length)} of {filtered.length} logs
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-3 py-1.5 rounded-lg bg-surface-card border border-border-subtle hover:bg-surface-hover disabled:opacity-50"
            >
              Previous
            </button>
            <span className="tabular-nums">
              Page {safePage} of {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="px-3 py-1.5 rounded-lg bg-surface-card border border-border-subtle hover:bg-surface-hover disabled:opacity-50"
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
    ? systemStatus.database
    : isConnected
      ? 'unknown'
      : 'disconnected';

  const healthMetrics = [
    {
      label: 'System API health',
      value: isConnected ? 'Connected' : 'Disconnected',
      sub: 'Confirms whether the backend server is reachable.',
      tone: isConnected ? 'text-status-operational' : 'text-severity-medium',
    },
    {
      label: `${dbLabel} database`,
      value: dbStatusLabel.charAt(0).toUpperCase() + dbStatusLabel.slice(1),
      sub:
        systemStatus.latencyMs !== null
          ? `Health probe response time: ${systemStatus.latencyMs} ms`
          : `Last checked: ${systemStatus.lastChecked}`,
      tone:
        dbStatusLabel === 'connected'
          ? 'text-status-operational'
          : isConnected
            ? 'text-severity-high'
            : 'text-severity-medium',
    },
    {
      label: 'Last successful sync',
      value: syncDisplay,
      sub: 'Most recent time TrailGuard refreshed live records.',
      tone: syncStamp ? 'text-primary' : 'text-text-muted',
    },
    {
      label: 'Active API endpoints',
      value: `${activeEndpointCount} / ${resolvedEndpoints.length}`,
      sub: 'Routes responding normally on the backend server.',
      tone: isConnected ? 'text-primary' : 'text-text-muted',
    },
  ];

  const visibleError = apiError || (!isConnected ? systemStatus.error : null);

  return (
    <div className="px-4 sm:px-6 py-5 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-[28px] sm:text-[32px] leading-[36px] sm:leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            Performance
          </h1>
          <p className="text-[14px] text-text-secondary max-w-2xl">
            System health, detection engine status, AI investigation mode, scenario replays, and
            benchmark comparisons between rule-only and hybrid detection.
          </p>
        </div>
        <button
          type="button"
          disabled={isLoading}
          onClick={onRefreshHealth}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 min-h-[38px] rounded-lg text-[12px] font-semibold transition-colors self-start ${
            isLoading
              ? 'bg-surface-container text-text-muted cursor-wait'
              : 'bg-primary text-on-primary hover:bg-secondary'
          }`}
        >
          <span className={`material-symbols-outlined text-[16px] ${isLoading ? 'animate-spin' : ''}`}>
            sync
          </span>
          <span>{isLoading ? 'Checking health...' : 'Refresh health'}</span>
        </button>
      </div>

      {visibleError && (
        <div
          role="alert"
          className="p-3.5 rounded-xl bg-severity-critical/10 border border-severity-critical/30 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[13px] text-severity-critical"
        >
          <span>{visibleError}</span>
          <button
            type="button"
            disabled={isLoading}
            onClick={onRefreshHealth}
            className="px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold self-start sm:self-auto shrink-0"
          >
            Retry
          </button>
        </div>
      )}

      {/* System Performance Cards */}
      <section className="flex flex-col gap-3">
        <h2 className="text-[16px] font-semibold text-text-primary">System performance</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {healthMetrics.map((m) => (
            <div
              key={m.label}
              className="rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col gap-1.5"
            >
              <span className="text-[12px] font-medium text-text-secondary">{m.label}</span>
              <span className={`text-[20px] font-bold tabular-nums break-words ${m.tone}`}>
                {m.value}
              </span>
              <span className="text-[12px] text-text-muted">{m.sub}</span>
            </div>
          ))}
        </div>
      </section>

      {/* AI & Detection Status */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-1.5">
          <h2 className="text-[15px] font-semibold text-text-primary">Detection performance</h2>
          <p className="text-[13px] text-text-secondary leading-relaxed">
            {systemStatus.ml
              ? `Anomaly model ${systemStatus.ml.model_version} is active alongside detection rules. Precision, recall, and false-positive rate appear in the benchmark comparison below.`
              : 'Detection engine status is unavailable until the backend connects. Run a benchmark below once connected to measure precision, recall, and false-positive rate.'}
          </p>
        </div>
        <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-1.5">
          <h2 className="text-[15px] font-semibold text-text-primary">
            AI investigation performance
          </h2>
          <p className="text-[13px] text-text-secondary leading-relaxed">
            {systemStatus.ai?.configured
              ? `External AI model (${systemStatus.ai.model}) is configured for narrative explanations with evidence verification.`
              : 'No external LLM key is configured on the server. TrailGuard uses local rule-based synthesis so investigations remain available without external calls.'}
          </p>
        </div>
      </section>

      {capabilities.length > 0 && (
        <CapabilityStatusPanel
          capabilities={capabilities}
          isLoading={isLoading}
          onRefresh={onRefreshHealth}
          lastSynced={syncStamp ? systemStatus.lastChecked : null}
        />
      )}

      {/* Endpoint & Monitoring Details (collapsible to keep page calm) */}
      <details className="rounded-xl bg-surface-card border border-border-subtle/70">
        <summary className="cursor-pointer px-5 py-4 text-[14px] font-semibold text-text-primary select-none">
          Endpoint &amp; component health details ({activeEndpointCount}/{resolvedEndpoints.length}{' '}
          active)
        </summary>
        <div className="px-5 pb-5 pt-2 flex flex-col gap-4 border-t border-border-subtle/50">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {resolvedEndpoints.map((ep) => (
              <div
                key={`${ep.method}-${ep.endpoint}`}
                className="p-3 rounded-lg bg-surface-container-low flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="font-mono text-[12px] font-semibold text-text-primary truncate">
                    {ep.method} {ep.endpoint}
                  </div>
                  <div className="text-[12px] text-text-muted truncate mt-0.5" title={ep.detail}>
                    {ep.detail}
                  </div>
                </div>
                <span
                  className={`text-[12px] font-semibold shrink-0 capitalize ${
                    ep.status === 'connected'
                      ? 'text-status-operational'
                      : ep.status === 'disconnected'
                        ? 'text-severity-medium'
                        : 'text-severity-critical'
                  }`}
                >
                  {ep.status}
                </span>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {systemStatus.tools.map((tool) => (
              <div
                key={tool.name}
                className="p-3 rounded-lg bg-surface-container-low flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="text-[13px] font-semibold text-text-primary truncate">
                    {tool.name}
                  </div>
                  <div className="text-[12px] text-text-muted truncate" title={tool.detail}>
                    {tool.detail}
                  </div>
                </div>
                <span
                  className={`text-[12px] font-semibold shrink-0 capitalize ${
                    tool.status === 'connected'
                      ? 'text-status-operational'
                      : tool.status === 'disconnected'
                        ? 'text-severity-medium'
                        : 'text-severity-critical'
                  }`}
                >
                  {tool.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      </details>

      {/* Anti-Tamper Agent Fleet & Heartbeats */}
      <AgentFleetPanel
        systemStatus={systemStatus}
        canMutate={canMutate}
        onToast={onToast}
      />

      {/* Restricted Folder File Captures & Static Analysis */}
      <RestrictedFilesPanel systemStatus={systemStatus} />

      {/* Scenario Testing, Benchmark Comparison & Public Dataset Training */}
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
    <div className="px-4 sm:px-6 py-5 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-[28px] sm:text-[32px] leading-[36px] sm:leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            Audit Trail
          </h1>
          <p className="text-[14px] text-text-secondary max-w-2xl">
            {dataOrigin === 'backend' && canReadAudit
              ? `Read-only activity log stored in ${dbLabel}. Entries are hash-chained and cannot be edited or deleted.`
              : 'Read-only record of analyst and system actions. Sign in with an Analyst or Admin account when connected to view persistent entries.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            aria-label="Filter audit entries"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search user, action, or target..."
            className="px-3 py-2 min-h-[38px] rounded-lg bg-surface-card text-[13px] text-text-primary placeholder:text-text-muted border border-border-subtle focus:outline-none focus:border-primary w-full sm:w-60"
          />
          <select
            aria-label="Filter audit outcome"
            value={outcomeFilter}
            onChange={(e) =>
              setOutcomeFilter(e.target.value as 'all' | 'SUCCESS' | 'QUEUED' | 'FLAGGED')
            }
            className="px-3 py-2 min-h-[38px] rounded-lg bg-surface-card text-[12px] text-text-primary border border-border-subtle focus:outline-none focus:border-primary"
          >
            <option value="all">Result: All</option>
            <option value="SUCCESS">Success</option>
            <option value="QUEUED">Queued</option>
            <option value="FLAGGED">Flagged / issue</option>
          </select>
          {dataOrigin === 'backend' && authSupported && !isAuthenticated && onOpenAuth && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="px-3.5 py-2 min-h-[38px] rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
            >
              Sign in
            </button>
          )}
        </div>
      </div>

      {auditError && (
        <div
          role="alert"
          className="p-3 rounded-xl bg-severity-critical/10 border border-severity-critical/30 flex items-center justify-between gap-2 text-[13px] text-severity-critical"
        >
          <span>Unable to load audit log: {auditError}</span>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="px-3 py-1.5 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover text-[12px] font-semibold shrink-0"
            >
              Retry
            </button>
          )}
        </div>
      )}

      <div className="rounded-xl bg-surface-card overflow-hidden border border-border-subtle/70">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px] min-w-[780px]">
            <thead>
              <tr className="bg-surface-container-low text-[12px] font-medium text-text-secondary">
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">User</th>
                <th className="py-3 px-4">Action</th>
                <th className="py-3 px-4">Target</th>
                <th className="py-3 px-4">Result</th>
                <th className="py-3 px-4">Related record</th>
                <th className="py-3 px-4">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle/50">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 px-4 text-center text-[13px] text-text-muted">
                    {entries.length === 0
                      ? canReadAudit
                        ? 'No audit records have been logged yet.'
                        : 'Sign in as Analyst or Admin while connected to view the audit trail.'
                      : 'No entries match your search or result filter.'}
                  </td>
                </tr>
              ) : (
                filtered.map((entry) => {
                  const isFlagged = entry.outcome === 'FLAGGED';
                  return (
                    <tr
                      key={entry.id}
                      className={`hover:bg-surface-hover/50 ${
                        isFlagged ? 'bg-severity-high/5' : ''
                      }`}
                    >
                      <td className="py-3 px-4 text-[12px] text-text-muted tabular-nums whitespace-nowrap">
                        {entry.timestamp}
                      </td>
                      <td className="py-3 px-4 text-text-primary font-medium whitespace-nowrap">
                        {entry.actor}
                      </td>
                      <td className="py-3 px-4 text-text-primary">{entry.action}</td>
                      <td className="py-3 px-4 font-mono text-[12px] text-secondary whitespace-nowrap">
                        {entry.target}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`text-[12px] font-semibold ${
                            entry.outcome === 'SUCCESS'
                              ? 'text-status-operational'
                              : isFlagged
                                ? 'text-severity-high'
                                : 'text-secondary'
                          }`}
                        >
                          {entry.outcome === 'FLAGGED'
                            ? 'Flagged'
                            : entry.outcome === 'QUEUED'
                              ? 'Queued'
                              : 'Success'}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-[12px] text-text-secondary whitespace-nowrap">
                        {entry.target}
                      </td>
                      <td className="py-3 px-4 text-[12px]">
                        <details>
                          <summary className="cursor-pointer text-primary hover:underline select-none">
                            Hash &amp; ID
                          </summary>
                          <div className="pt-1 font-mono text-[11px] text-text-muted space-y-0.5">
                            <div>ID: {entry.id}</div>
                            <div className="break-all">Signature: {entry.hash}</div>
                          </div>
                        </details>
                      </td>
                    </tr>
                  );
                })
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
  onOpenAuth?: (view?: AuthModalView) => void;
  onLogout?: () => void;
  onCreateUser?: (payload: {
    username: string;
    password: string;
    role: UserRole;
    display_name: string;
  }) => Promise<CreateUserOutcome>;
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
  onLogout,
  onCreateUser,
  onTrainMlModel,
  onToast,
}) => {
  const [dualAuth, setDualAuth] = useState(true);
  const [threshold, setThreshold] = useState(80);
  const [urlInput, setUrlInput] = useState(apiBaseUrl);
  const dbLabel = formatDatabaseLabel(systemStatus.databaseBackend);
  const canTrainMl = Boolean(rbac?.canTrainMl);
  const expiryInfo = useMemo(
    () => parseTokenExpiryDisplay(authSession?.token),
    [authSession?.token]
  );
  const authCapabilities = useMemo(
    () => buildBackendAuthCapabilities(authStatus, authSupported),
    [authStatus, authSupported]
  );

  useEffect(() => {
    setUrlInput(apiBaseUrl);
  }, [apiBaseUrl]);

  const permissionItems = [
    { label: 'Triage alerts & post incident notes', allowed: Boolean(rbac?.canAnalystMutate), req: 'Analyst or Admin' },
    { label: 'Read Audit Trail & Response Queue', allowed: Boolean(rbac?.canReadAudit), req: 'Analyst or Admin' },
    { label: 'Run benchmarks & scenario replays', allowed: Boolean(rbac?.canRunBenchmarks), req: 'Analyst or Admin' },
    { label: 'Approve, reject & undo SOAR actions', allowed: Boolean(rbac?.canApproveOrRejectSoar), req: 'Admin only' },
    { label: 'Retrain anomaly detection ML model', allowed: canTrainMl, req: 'Admin only' },
  ];

  return (
    <div className="px-4 sm:px-6 py-5 flex flex-col gap-5 max-w-[1100px] mx-auto w-full">
      <div className="flex flex-col gap-1">
        <h1 className="text-[28px] sm:text-[32px] leading-[36px] sm:leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
          Settings
        </h1>
        <p className="text-[14px] text-text-secondary">
          Manage your session, role permissions, backend connection, safety preferences, and display
          mode. No secret keys or tokens are shown here.
        </p>
      </div>

      {/* 1. Account & Session */}
      <section className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex flex-col gap-1">
            <h2 className="text-[16px] font-semibold text-text-primary">Account &amp; session</h2>
            <p className="text-[13px] text-text-secondary">
              {authSession
                ? `Signed in as ${authSession.user.display_name || authSession.user.username} (@${authSession.user.username}).`
                : authStatus?.bootstrap_required
                  ? 'First-time setup ready: create the initial Admin account to enable editing.'
                  : authSupported
                    ? 'Browsing in guest view. Sign in to edit incidents, triage alerts, or review queues.'
                    : 'User accounts are not available on the current backend.'}
            </p>
            {authSession && (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-text-muted mt-1">
                <span>ID: {authSession.user.user_id}</span>
                <span>Role: {authSession.user.role.toUpperCase()}</span>
                <span
                  className={
                    expiryInfo.isExpiringSoon ? 'text-severity-high font-semibold' : undefined
                  }
                >
                  {expiryInfo.formattedRemaining}
                </span>
              </div>
            )}
          </div>
          {onOpenAuth && (
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {!authSession && authSupported && !authStatus?.bootstrap_required && (
                <>
                  <button
                    type="button"
                    onClick={() => onOpenAuth('signup')}
                    className="px-3.5 py-2 min-h-[38px] rounded-lg bg-surface-container-low border border-border-subtle text-text-primary text-[12px] font-medium hover:bg-surface-hover transition-colors"
                  >
                    Request account
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenAuth('forgot')}
                    className="px-3.5 py-2 min-h-[38px] rounded-lg bg-surface-container-low border border-border-subtle text-text-secondary text-[12px] font-medium hover:text-text-primary hover:bg-surface-hover transition-colors"
                  >
                    Recovery
                  </button>
                </>
              )}
              {authSession && onLogout && (
                <button
                  type="button"
                  onClick={onLogout}
                  className="px-3.5 py-2 min-h-[38px] rounded-lg bg-severity-critical/15 text-severity-critical border border-severity-critical/30 text-[12px] font-semibold hover:bg-severity-critical/25 transition-colors"
                >
                  Sign out
                </button>
              )}
              <button
                type="button"
                disabled={!authSupported}
                onClick={() => onOpenAuth('login')}
                className="px-4 py-2 min-h-[38px] rounded-lg bg-primary text-on-primary text-[13px] font-semibold hover:bg-secondary transition-colors disabled:opacity-50"
              >
                {authSession
                  ? 'Manage session'
                  : authStatus?.bootstrap_required
                    ? 'Set up Admin account'
                    : 'Sign in'}
              </button>
            </div>
          )}
        </div>

        {/* Honest authentication security posture */}
        <details className="rounded-lg bg-surface-container-low border border-border-subtle/70 p-3">
          <summary className="cursor-pointer text-[12px] font-semibold text-text-primary">
            Authentication security controls &amp; backend support status
          </summary>
          <div className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-2">
            {authCapabilities.map((item) => (
              <div
                key={item.id}
                className="p-2.5 rounded-lg bg-surface-card border border-border-subtle/60 flex flex-col gap-0.5 text-[12px]"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-text-primary">{item.label}</span>
                  <span
                    className={`font-mono text-[10px] font-semibold uppercase shrink-0 ${
                      item.supported ? 'text-status-operational' : 'text-text-muted'
                    }`}
                  >
                    {item.statusLabel}
                  </span>
                </div>
                <span className="text-[11px] text-text-muted leading-snug">{item.detail}</span>
              </div>
            ))}
          </div>
        </details>
      </section>

      {/* Admin-only Individual Account Provisioning (hidden from anonymous, viewer, and analyst) */}
      {rbac?.canAdminMutate && onCreateUser && (
        <AdminUserProvisionPanel onCreateUser={onCreateUser} />
      )}

      {/* 2. User Role & Permissions */}
      <section className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
        <div>
          <h2 className="text-[16px] font-semibold text-text-primary">User role &amp; permissions</h2>
          <p className="text-[13px] text-text-secondary">
            Current role:{' '}
            <strong className="text-text-primary capitalize">
              {authSession ? authSession.user.role : 'Guest viewer'}
            </strong>
            . All restrictions are enforced by the backend server.
          </p>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
          {ROLE_CATALOG.map((r) => {
            const isCurrent = authSession?.user.role === r.role;
            return (
              <div
                key={r.role}
                className={`p-3 rounded-lg border text-[12px] ${
                  isCurrent
                    ? 'bg-primary/10 border-primary/40'
                    : 'bg-surface-container-low border-border-subtle/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-text-primary">{r.title}</span>
                  {isCurrent && (
                    <span className="font-mono text-[10px] font-semibold uppercase text-primary">
                      Current
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-text-secondary mt-1 leading-snug">{r.summary}</p>
              </div>
            );
          })}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {permissionItems.map((perm) => (
            <div
              key={perm.label}
              className="p-3 rounded-lg bg-surface-container-low flex items-center justify-between gap-2 text-[12px]"
            >
              <div className="min-w-0">
                <div className="text-text-primary font-medium">{perm.label}</div>
                <div className="text-text-muted">{perm.req}</div>
              </div>
              <span
                className={`font-semibold shrink-0 ${
                  perm.allowed ? 'text-status-operational' : 'text-text-muted'
                }`}
              >
                {perm.allowed ? 'Allowed' : 'Locked'}
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* 3. Backend Connection & Database */}
      <section className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-[16px] font-semibold text-text-primary">
              Backend connection &amp; database
            </h2>
            <p className="text-[13px] text-text-secondary">
              Status:{' '}
              <strong className="capitalize text-text-primary">
                {systemStatus.connectionState}
              </strong>
              {systemStatus.connectionState === 'connected' ? ` · ${dbLabel}` : ''} ·{' '}
              {systemStatus.message}
            </p>
            {systemStatus.error && (
              <p className="text-[12px] text-severity-medium mt-0.5">{systemStatus.error}</p>
            )}
          </div>
          <button
            type="button"
            disabled={isLoading}
            onClick={onTestHealth}
            className="px-3.5 py-2 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover text-[12px] font-semibold text-primary whitespace-nowrap self-start disabled:opacity-60"
          >
            {isLoading ? 'Testing...' : 'Test connection'}
          </button>
        </div>

        <div className="flex flex-col sm:flex-row gap-2">
          <input
            type="url"
            aria-label="FastAPI Backend Base URL"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://your-trailguard-backend.example.com"
            className="flex-1 px-3 py-2.5 rounded-lg bg-surface-container-low text-text-primary font-mono text-[13px] border border-border-subtle focus:outline-none focus:border-primary"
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
                  onToast('Backend URL must start with http:// or https://.', 'warning');
                  return;
                }
                onSaveApiBaseUrl(trimmed);
              } catch {
                onToast('Enter a valid http:// or https:// URL.', 'warning');
              }
            }}
            className="px-4 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors whitespace-nowrap disabled:opacity-60"
          >
            Save &amp; check
          </button>
          {urlInput.trim().length > 0 && (
            <button
              type="button"
              disabled={isLoading}
              onClick={() => {
                setUrlInput('');
                onSaveApiBaseUrl('');
              }}
              className="px-3 py-2 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary text-[12px] transition-colors whitespace-nowrap disabled:opacity-60"
            >
              Clear
            </button>
          )}
        </div>
      </section>

      {/* 4. AI & ML Status */}
      <section className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h2 className="text-[16px] font-semibold text-text-primary">AI &amp; ML status</h2>
          <p className="text-[13px] text-text-secondary">
            ML anomaly model:{' '}
            <strong className="font-mono text-text-primary">
              {systemStatus.ml?.model_version ?? 'Unavailable'}
            </strong>
            {' · '}
            AI explanations:{' '}
            <strong className="text-text-primary">
              {systemStatus.ai?.configured
                ? systemStatus.ai.model
                : 'Local rule-based synthesis'}
            </strong>
          </p>
          {!canTrainMl && (
            <p className="text-[12px] text-text-muted">
              Retraining the IsolationForest model is restricted to Admin accounts when the backend
              is connected.
            </p>
          )}
        </div>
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
            className="px-4 py-2 min-h-[38px] rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors disabled:opacity-50 shrink-0"
          >
            {mlTraining ? 'Training model...' : 'Retrain ML model'}
          </button>
        )}
      </section>

      {/* 5. SOAR Safety & Display Preferences */}
      <section className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-4">
        <h2 className="text-[16px] font-semibold text-text-primary">
          SOAR safety &amp; display preferences
        </h2>

        <div className="flex items-center justify-between gap-4 pb-3 border-b border-border-subtle/50">
          <div>
            <div className="text-[14px] font-medium text-text-primary">Appearance theme</div>
            <div className="text-[12px] text-text-secondary">
              Switch between low-glare Dark mode and high-contrast Light mode.
            </div>
          </div>
          <button
            type="button"
            onClick={onToggleTheme}
            className="px-3.5 py-2 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover text-[12px] font-semibold text-primary inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <span className="material-symbols-outlined text-[16px]">
              {theme === 'dark' ? 'dark_mode' : 'light_mode'}
            </span>
            <span>{theme === 'dark' ? 'Dark theme' : 'Light theme'}</span>
          </button>
        </div>

        <div className="flex items-center justify-between gap-4 pb-3 border-b border-border-subtle/50">
          <div>
            <div className="text-[14px] font-medium text-text-primary">Live updates &amp; polling</div>
            <div className="text-[12px] text-text-secondary">
              Automatically refresh via Server-Sent Events with a 10-second polling fallback.
            </div>
          </div>
          <button
            type="button"
            onClick={onToggleAutoRefresh}
            className={`px-3.5 py-2 rounded-lg text-[12px] font-semibold transition-colors whitespace-nowrap ${
              autoRefresh
                ? 'bg-primary text-on-primary'
                : 'bg-surface-container text-text-secondary'
            }`}
          >
            {autoRefresh ? 'On' : 'Paused'}
          </button>
        </div>

        <div className="flex items-center justify-between gap-4 pb-3 border-b border-border-subtle/50">
          <div>
            <div className="text-[14px] font-medium text-text-primary">
              High-impact confirmation prompts
            </div>
            <div className="text-[12px] text-text-secondary">
              Require the 6-question safety modal before high-risk approvals, live runs, or
              rollbacks.
            </div>
          </div>
          <button
            type="button"
            onClick={() => {
              setDualAuth((d) => !d);
              onToast('Local safety preference updated.', 'info');
            }}
            className={`px-3.5 py-2 rounded-lg text-[12px] font-semibold transition-colors whitespace-nowrap ${
              dualAuth ? 'bg-primary text-on-primary' : 'bg-surface-container text-text-secondary'
            }`}
          >
            {dualAuth ? 'Always ask' : 'Standard'}
          </button>
        </div>

        <div className="flex flex-col gap-2">
          <div className="flex items-center justify-between text-[13px]">
            <span className="font-medium text-text-primary">Anomaly review threshold</span>
            <span className="font-mono font-bold text-primary tabular-nums">{threshold} / 100</span>
          </div>
          <input
            type="range"
            aria-label="Anomaly review threshold"
            min={50}
            max={95}
            value={threshold}
            onChange={(e) => setThreshold(Number(e.target.value))}
            className="accent-primary cursor-pointer"
          />
          <span className="text-[12px] text-text-muted">
            Scores above this level stand out for closer analyst review (local display setting).
          </span>
        </div>
      </section>

      {/* 6. System Information */}
      <section className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-2 text-[13px]">
        <h2 className="text-[16px] font-semibold text-text-primary">System information</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-text-secondary">
          <div>
            <span className="text-text-muted">Database backend: </span>
            <span className="text-text-primary font-medium">{dbLabel}</span>
          </div>
          <div>
            <span className="text-text-muted">Last health check: </span>
            <span className="text-text-primary tabular-nums">{systemStatus.lastChecked}</span>
          </div>
          <div>
            <span className="text-text-muted">ML training endpoint: </span>
            <span className="text-text-primary">
              {mlSupported ? 'Available' : 'Unavailable'}
            </span>
          </div>
          <div>
            <span className="text-text-muted">Security note: </span>
            <span className="text-text-primary">Secrets and API keys stay server-side only</span>
          </div>
        </div>
      </section>
    </div>
  );
};
