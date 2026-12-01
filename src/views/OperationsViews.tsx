import React, { useEffect, useState } from 'react';
import { AlertEvent, AuditEntry, DataOrigin, ResponseQueueItem, SystemStatus } from '../types/soc';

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
  const backendReady = systemStatus.connectionState === 'connected';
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
            Analyst staging queue for containment proposals. No automated firewall or host blocking executes without a validated FastAPI SOAR integration.
          </p>
        </div>
        <span
          className={`px-2.5 py-1 rounded-full font-mono text-[11px] font-semibold uppercase self-start ${
            backendReady
              ? 'bg-status-operational/15 text-status-operational'
              : 'bg-severity-medium/15 text-severity-medium'
          }`}
        >
          SOAR Bridge: {backendReady ? 'CONNECTED' : 'UNAVAILABLE (DRY-RUN)'}
        </span>
      </div>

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
              {queue.map((item) => (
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
                          onClick={() => onApprove(item.id)}
                          className="px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
                        >
                          {backendReady ? 'Approve & Execute' : 'Record Approval'}
                        </button>
                        <button
                          type="button"
                          onClick={() => onReject(item.id)}
                          className="px-2.5 py-1 rounded bg-surface-container text-text-secondary hover:text-severity-critical font-mono text-[11px] transition-colors"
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
              ))}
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
}

export const LogManagementView: React.FC<LogManagementProps> = ({ alerts, dataOrigin }) => {
  const [query, setQuery] = useState('');
  const filtered = alerts.filter((a) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      a.id.toLowerCase().includes(q) ||
      a.host.toLowerCase().includes(q) ||
      a.sourceTool.toLowerCase().includes(q) ||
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
            {dataOrigin !== 'backend' && (
              <span className="px-2 py-0.5 rounded bg-severity-medium/15 text-severity-medium font-mono text-[10px] font-semibold uppercase">
                Demo Sample Archive · Not Live Logs
              </span>
            )}
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            Log Management
          </h1>
          <p className="text-[14px] text-text-secondary">
            Immutable ECS-v8 normalized event logs with SHA-256 integrity hashes across all ingestors.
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

      <div className="rounded-xl bg-surface-card p-4 flex flex-col gap-2 font-mono text-[11px]">
        {filtered.map((a) => (
          <div
            key={a.id}
            className="p-3 rounded-lg bg-surface-container-low flex flex-col gap-1 hover:bg-surface-hover transition-colors"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-primary font-semibold">{a.timestamp}</span>
                <span className="text-secondary">[{a.sourceTool}]</span>
                <span className="text-text-primary">{a.host}</span>
              </div>
              <span className="text-text-muted">sha256:{a.attributes.sha256}</span>
            </div>
            <div className="text-text-secondary overflow-x-auto">
              <code>{JSON.stringify({ id: a.id, ...a.rawPayload })}</code>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

interface PerformanceViewProps {
  systemStatus: SystemStatus;
  onRefreshHealth: () => void;
}

export const PerformanceView: React.FC<PerformanceViewProps> = ({
  systemStatus,
  onRefreshHealth,
}) => {
  const isConnected = systemStatus.connectionState === 'connected';
  const metrics = [
    {
      label: 'FastAPI Connection State',
      value: isConnected ? 'CONNECTED' : 'DISCONNECTED',
      sub: systemStatus.apiBaseUrl,
    },
    {
      label: 'Health Probe Latency',
      value: systemStatus.latencyMs !== null ? `${systemStatus.latencyMs} ms` : 'Disconnected',
      sub: `Last checked ${systemStatus.lastChecked}`,
    },
    {
      label: 'Active Data Origin',
      value: systemStatus.dataOrigin === 'backend' ? 'LIVE BACKEND' : 'DEMO DATA FALLBACK',
      sub: isConnected ? 'Serving FastAPI endpoints' : 'Offline demo dataset · not live detections',
    },
    {
      label: 'Endpoints Ready',
      value: isConnected ? '6 / 6' : '0 / 6',
      sub: '/health, /api/alerts, /api/incidents, /api/metrics',
    },
  ];

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-widest">
            OPERATIONS / MONITORING TOOL STATUS
          </span>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            System & Monitoring Health
          </h1>
          <p className="text-[14px] text-text-secondary">
            Live FastAPI backend connectivity, endpoint readiness, and component availability states (connected, disconnected, unavailable).
          </p>
        </div>
        <button
          type="button"
          onClick={onRefreshHealth}
          className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors self-start"
        >
          <span className="material-symbols-outlined text-[16px]">sync</span>
          <span>Check /health</span>
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {metrics.map((m) => (
          <div key={m.label} className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-2">
            <span className="font-mono text-[11px] text-text-muted uppercase">{m.label}</span>
            <span className="font-mono text-[22px] font-bold text-primary tabular-nums">
              {m.value}
            </span>
            <span className="text-[12px] text-text-secondary truncate">{m.sub}</span>
          </div>
        ))}
      </div>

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
            OPERATIONS / IMMUTABLE LEDGER
          </span>
          {dataOrigin !== 'backend' && (
            <span className="px-2 py-0.5 rounded bg-severity-medium/15 text-severity-medium font-mono text-[10px] font-semibold uppercase">
              Demo Sample Session Ledger
            </span>
          )}
        </div>
        <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
          Audit Trail
        </h1>
        <p className="text-[14px] text-text-secondary">
          Cryptographically signed record of every analyst triage decision, playbook execution, and rule mutation.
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
          Configure display contrast, FastAPI backend base URL (VITE_API_BASE_URL), stream polling, and triage guardrails.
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
            </div>
            <button
              type="button"
              onClick={onTestHealth}
              className="px-3 py-1.5 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover font-mono text-[11px] font-semibold text-primary whitespace-nowrap self-start"
            >
              Test GET /health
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
              onClick={() => onSaveApiBaseUrl(urlInput)}
              className="px-4 py-2 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors whitespace-nowrap"
            >
              Apply & Probe Backend
            </button>
            {urlInput.trim().length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setUrlInput('');
                  onSaveApiBaseUrl('');
                }}
                className="px-3 py-2 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary font-mono text-[11px] transition-colors whitespace-nowrap"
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
