import React, { useEffect, useState } from 'react';
import {
  AlertEvent,
  AuditEntry,
  DataOrigin,
  EndpointCapabilityStatus,
  ResponseQueueItem,
  SystemStatus,
} from '../types/soc';
import {
  buildSystemEndpointStatuses,
  formatDisplayTimestamp,
} from '../utils/socAnalytics';

interface SimulationLabProps {
  onInjectScenario: (scenario: {
    title: string;
    tag: string;
    host: string;
    hostKey: string;
    sourceTool: string;
    sourceKey: string;
    severity: 'critical' | 'high' | 'medium';
    description: string;
    mitreId: string;
  }) => void;
}

const SCENARIOS = [
  {
    id: 'sim-sudo',
    title: 'Sudo Heap Overflow Exploit Probe',
    tag: 'CVE-2021-3156',
    host: 'auth-srv-us-east.corp',
    hostKey: 'auth-srv',
    sourceTool: 'auditd/syslog',
    sourceKey: 'auditd',
    severity: 'critical' as const,
    mitreId: 'T1068',
    description:
      'Simulated Baron Samedit sudoedit heap buffer overflow spawning an interactive root shell.',
  },
  {
    id: 'sim-dns',
    title: 'High-Entropy DNS TXT Exfiltration',
    tag: 'DNS-C2',
    host: 'k8s-ingress-prod-02',
    hostKey: 'k8s-ingress',
    sourceTool: 'Zeek Network',
    sourceKey: 'zeek',
    severity: 'high' as const,
    mitreId: 'T1071.004',
    description:
      'Synthetic base32-encoded payload chunks dispatched to isolated sinkhole nameserver.',
  },
  {
    id: 'sim-kerb',
    title: 'Kerberoasting RC4_HMAC Ticket Sweep',
    tag: 'T1558.003',
    host: 'vpn-edge-gateway-eu',
    hostKey: 'gw-vpn',
    sourceTool: 'Suricata IDS',
    sourceKey: 'suricata',
    severity: 'high' as const,
    mitreId: 'T1558.003',
    description:
      'Simulated TGS-REQ enumeration targeting service principal accounts with weak RC4 cipher.',
  },
  {
    id: 'sim-cron',
    title: 'Shared Memory Cron Persistence Drop',
    tag: 'T1053.003',
    host: 'db-cluster-node-04',
    hostKey: 'db-cluster',
    sourceTool: 'CrowdStrike EDR',
    sourceKey: 'edr',
    severity: 'medium' as const,
    mitreId: 'T1053.003',
    description:
      'Synthetic crontab mutation referencing hidden payload in /dev/shm/.systemd-cache.',
  },
];

export const SimulationLabView: React.FC<SimulationLabProps> = ({ onInjectScenario }) => {
  const [lastLaunched, setLastLaunched] = useState<string | null>(null);

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div>
        <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
          OPERATIONS / ADVERSARY EMULATION
        </span>
        <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
          Simulation Lab
        </h1>
        <p className="text-[14px] text-text-secondary">
          Inject isolated synthetic attack vectors into the TrailGuard detection stream to validate rules and analyst triage workflows.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {SCENARIOS.map((sc) => (
          <div
            key={sc.id}
            className="rounded-xl bg-surface-card p-5 flex flex-col justify-between gap-4 border border-border-subtle/60"
          >
            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-secondary font-semibold">
                  MITRE {sc.mitreId} · {sc.sourceTool}
                </span>
                <span
                  className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold uppercase ${
                    sc.severity === 'critical'
                      ? 'bg-severity-critical/15 text-severity-critical'
                      : sc.severity === 'high'
                        ? 'bg-severity-high/15 text-severity-high'
                        : 'bg-severity-medium/15 text-severity-medium'
                  }`}
                >
                  {sc.severity}
                </span>
              </div>
              <h2 className="text-[16px] font-semibold text-text-primary">{sc.title}</h2>
              <p className="text-[13px] text-text-secondary leading-relaxed">{sc.description}</p>
            </div>

            <div className="flex items-center justify-between pt-3 border-t border-border-subtle/50">
              <span className="font-mono text-[11px] text-text-muted">Target: {sc.host}</span>
              <button
                type="button"
                onClick={() => {
                  onInjectScenario(sc);
                  setLastLaunched(sc.id);
                }}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
              >
                <span className="material-symbols-outlined text-[16px]">bolt</span>
                <span>{lastLaunched === sc.id ? 'Injected into Stream' : 'Launch Vector'}</span>
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

interface ResponseQueueProps {
  queue: ResponseQueueItem[];
  systemStatus: SystemStatus;
  onApprove: (id: string) => void;
  onReject: (id: string) => void;
}

export const ResponseQueueView: React.FC<ResponseQueueProps> = ({
  queue,
  systemStatus,
  onApprove,
  onReject,
}) => {
  const isBackendConnected = systemStatus.connectionState === 'connected';
  const soarExecutable = false; // No /api/soar/* or analyst auth endpoints exist in backend yet

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
            OPERATIONS / RESPONSE STAGING QUEUE
          </span>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            Response Queue
          </h1>
          <p className="text-[14px] text-text-secondary">
            Analyst staging queue for containment proposals. Live containment actions remain disabled until backend SOAR and authorization endpoints are implemented.
          </p>
        </div>
        <span className="px-2.5 py-1 rounded-full font-mono text-[11px] font-semibold uppercase self-start bg-severity-medium/15 text-severity-medium">
          {isBackendConnected
            ? 'SOAR Bridge: UNAVAILABLE (READ-ONLY)'
            : 'SOAR Bridge: UNAVAILABLE (DEMO DRY-RUN)'}
        </span>
      </div>

      {isBackendConnected && (
        <div className="p-3.5 rounded-lg bg-surface-card border border-severity-medium/30 flex items-center gap-2.5">
          <span className="material-symbols-outlined text-severity-medium text-[18px] shrink-0">
            lock
          </span>
          <span className="font-mono text-[11px] text-text-secondary">
            Read-Only Backend Mode: FastAPI /api/soar/* endpoints and user authorization are unavailable. Queue entries shown below are local preview templates and execution actions are disabled.
          </span>
        </div>
      )}

      <div className="rounded-xl bg-surface-card overflow-hidden border border-border-subtle/60">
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
                <th className="py-3 px-4 text-right">Review</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle/50">
              {queue.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 px-4 text-center font-mono text-[11px] text-text-muted">
                    No containment proposals queued.
                  </td>
                </tr>
              ) : (
                queue.map((item) => (
                  <tr key={item.id} className="hover:bg-surface-hover/60 transition-colors">
                    <td className="py-3 px-4 font-mono text-[11px] text-primary font-semibold">
                      {item.id}
                    </td>
                    <td className="py-3 px-4 text-text-primary font-medium">{item.action}</td>
                    <td className="py-3 px-4 font-mono text-[11px] text-text-secondary">
                      {item.target}
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-secondary">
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
                    <td className="py-3 px-4 font-mono text-[11px]">
                      <span
                        className={
                          item.status === 'EXECUTED'
                            ? 'text-status-operational'
                            : item.status === 'REJECTED'
                              ? 'text-text-muted'
                              : 'text-severity-high'
                        }
                      >
                        {item.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      {item.status === 'PENDING BACKEND SOAR' ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isBackendConnected && !soarExecutable}
                            title={
                              isBackendConnected
                                ? 'Disabled in Read-Only Backend Mode: backend SOAR endpoint & authorization unavailable.'
                                : 'Record dry-run approval in Demo Mode'
                            }
                            onClick={() => {
                              if (!isBackendConnected) onApprove(item.id);
                            }}
                            className={`px-2.5 py-1 rounded font-mono text-[11px] font-semibold transition-colors ${
                              isBackendConnected && !soarExecutable
                                ? 'bg-surface-container text-text-muted opacity-55 cursor-not-allowed'
                                : 'bg-primary text-on-primary hover:bg-secondary'
                            }`}
                          >
                            {isBackendConnected ? 'Unavailable (Read-Only)' : 'Record Dry-Run'}
                          </button>
                          <button
                            type="button"
                            disabled={isBackendConnected && !soarExecutable}
                            title={
                              isBackendConnected
                                ? 'Disabled in Read-Only Backend Mode: backend SOAR endpoint unavailable.'
                                : 'Dismiss dry-run proposal'
                            }
                            onClick={() => {
                              if (!isBackendConnected) onReject(item.id);
                            }}
                            className={`px-2.5 py-1 rounded font-mono text-[11px] transition-colors ${
                              isBackendConnected && !soarExecutable
                                ? 'bg-surface-container text-text-muted opacity-55 cursor-not-allowed'
                                : 'bg-surface-container text-text-secondary hover:text-severity-critical'
                            }`}
                          >
                            Dismiss
                          </button>
                        </div>
                      ) : (
                        <span className="font-mono text-[11px] text-text-muted">
                          Logged · {item.timestamp}
                        </span>
                      )}
                    </td>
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

interface LogManagementProps {
  alerts: AlertEvent[];
  dataOrigin: DataOrigin;
  isLoading?: boolean;
  apiError?: string | null;
  onRetry?: () => void;
}

export const LogManagementView: React.FC<LogManagementProps> = ({
  alerts,
  dataOrigin,
  isLoading = false,
  apiError = null,
  onRetry,
}) => {
  const [query, setQuery] = useState('');
  const filtered = alerts.filter((a) => {
    const q = query.trim().toLowerCase();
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

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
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
                Demo Sample Archive · Not Live Logs
              </span>
            )}
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            Log Management
          </h1>
          <p className="text-[14px] text-text-secondary">
            Normalized telemetry records synced from active backend alert feeds or demo archive.
          </p>
        </div>
        <div className="relative w-full sm:w-80">
          <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-text-muted text-[18px]">
            search
          </span>
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter raw logs, host, rule..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-card text-[12px] text-text-primary placeholder:text-text-muted border border-border-subtle focus:outline-none focus:border-primary"
          />
        </div>
      </div>

      {apiError && dataOrigin === 'backend' && (
        <div
          role="alert"
          className="p-3 rounded-lg bg-severity-critical/10 border border-severity-critical/30 flex items-center justify-between gap-3"
        >
          <span className="font-mono text-[11px] text-severity-critical">
            Failed to load telemetry logs: {apiError}
          </span>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold"
            >
              Retry
            </button>
          )}
        </div>
      )}

      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col gap-2 font-mono text-[11px]">
        {isLoading ? (
          [0, 1, 2].map((i) => (
            <div key={i} className="h-16 rounded-lg bg-surface-container-low animate-pulse" />
          ))
        ) : filtered.length === 0 ? (
          <div className="py-8 text-center text-text-muted">
            {alerts.length === 0
              ? 'No telemetry records returned by backend /api/alerts.'
              : 'No logs match this filter query.'}
          </div>
        ) : (
          filtered.map((a) => (
            <div
              key={a.event_id || a.id}
              className="p-3 rounded-lg bg-surface-container-low flex flex-col gap-1 hover:bg-surface-hover transition-colors"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-primary font-semibold">{a.timestamp}</span>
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
    </div>
  );
};

interface PerformanceViewProps {
  systemStatus: SystemStatus;
  isLoading?: boolean;
  apiError?: string | null;
  lastSuccessfulSync?: string | null;
  endpointStatuses?: EndpointCapabilityStatus[];
  onRefreshHealth: () => void;
}

export const PerformanceView: React.FC<PerformanceViewProps> = ({
  systemStatus,
  isLoading = false,
  apiError = null,
  lastSuccessfulSync = null,
  endpointStatuses,
  onRefreshHealth,
}) => {
  const isConnected = systemStatus.connectionState === 'connected';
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
      label: 'Database Connectivity',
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
          ? 'Serving FastAPI telemetry (Rule-based /analyze live; SOAR & write unavailable)'
          : 'Demo dataset fallback active',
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
            Live FastAPI /health telemetry, SQLite database status, endpoint availability, and capability state breakdown.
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

      {/* Endpoint & Feature Availability Table */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h2 className="text-[16px] font-semibold text-text-primary">
            Backend Endpoint & Capability Matrix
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
                    <span className="px-1.5 py-0.5 rounded bg-surface-container font-mono text-[10px] font-semibold text-primary">
                      {ep.method}
                    </span>
                    <span className="font-mono text-[12px] font-semibold text-text-primary truncate">
                      {ep.endpoint}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-text-muted truncate mt-1">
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
                  <span className="font-mono text-[11px] text-text-muted truncate">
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
    </div>
  );
};

interface AuditTrailProps {
  entries: AuditEntry[];
  dataOrigin: DataOrigin;
}

export const AuditTrailView: React.FC<AuditTrailProps> = ({ entries, dataOrigin }) => {
  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div>
        <div className="flex items-center gap-2 flex-wrap">
          <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
            OPERATIONS / SESSION AUDIT LEDGER
          </span>
          <span className="px-2 py-0.5 rounded bg-severity-medium/15 text-severity-medium font-mono text-[10px] font-semibold uppercase">
            {dataOrigin === 'backend'
              ? 'Client Session Ledger (/api/audit not implemented in backend)'
              : 'Demo Sample Session Ledger'}
          </span>
        </div>
        <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
          Audit Trail
        </h1>
        <p className="text-[14px] text-text-secondary">
          Client-side audit log of session navigation and sync checks. Persistent backend audit trails require a dedicated FastAPI /api/audit endpoint.
        </p>
      </div>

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
              {entries.map((entry) => (
                <tr key={entry.id} className="hover:bg-surface-hover/50">
                  <td className="py-3 px-4 text-primary font-semibold">{entry.id}</td>
                  <td className="py-3 px-4 text-text-muted tabular-nums">{entry.timestamp}</td>
                  <td className="py-3 px-4 text-text-primary">{entry.actor}</td>
                  <td className="py-3 px-4 font-sans text-[12px] text-text-primary">
                    {entry.action}
                  </td>
                  <td className="py-3 px-4 text-secondary">{entry.target}</td>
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
                  <td className="py-3 px-4 text-text-muted">{entry.hash}</td>
                </tr>
              ))}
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
  onToast,
}) => {
  const [dualAuth, setDualAuth] = useState(true);
  const [threshold, setThreshold] = useState(80);
  const [urlInput, setUrlInput] = useState(apiBaseUrl);

  useEffect(() => {
    setUrlInput(apiBaseUrl);
  }, [apiBaseUrl]);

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
              placeholder="https://your-fastapi-backend.onrender.com (leave empty for Demo Mode)"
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
                Use Demo Mode
              </button>
            )}
          </div>
        </div>

        <div className="flex items-center justify-between gap-4 py-2 border-b border-border-subtle/50">
          <div>
            <h2 className="text-[14px] font-semibold text-text-primary">
              Auto-Refresh Telemetry Polling
            </h2>
            <p className="text-[12px] text-text-secondary">
              Automatically poll detection buffers when connected to the FastAPI backend.
            </p>
          </div>
          <button
            type="button"
            onClick={onToggleAutoRefresh}
            className={`px-3 py-1.5 rounded-lg font-mono text-[11px] font-semibold transition-colors ${
              autoRefresh
                ? 'bg-primary text-on-primary'
                : 'bg-surface-container text-text-secondary'
            }`}
          >
            {autoRefresh ? 'ENABLED' : 'PAUSED'}
          </button>
        </div>

        <div className="flex items-center justify-between gap-4 py-2 border-b border-border-subtle/50">
          <div>
            <h2 className="text-[14px] font-semibold text-text-primary">
              Human-in-the-Loop SOAR Safety Gate
            </h2>
            <p className="text-[12px] text-text-secondary">
              Require explicit analyst approval and backend SOAR confirmation before committing containment proposals.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setDualAuth((d) => !d);
              onToast('SOAR approval policy updated.', 'info');
            }}
            className={`px-3 py-1.5 rounded-lg font-mono text-[11px] font-semibold transition-colors ${
              dualAuth ? 'bg-primary text-on-primary' : 'bg-surface-container text-text-secondary'
            }`}
          >
            {dualAuth ? 'ENFORCED' : 'SINGLE SIGN-OFF'}
          </button>
        </div>

        <div className="flex flex-col gap-2 py-2">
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
      </div>
    </div>
  );
};
