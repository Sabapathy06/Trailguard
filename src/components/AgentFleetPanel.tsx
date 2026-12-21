import React, { useCallback, useEffect, useState } from 'react';
import { AgentHealthStatus, SystemStatus } from '../types/soc';
import { checkStaleAgentsApi, fetchAgentHealthApi } from '../services/trailguardApi';
import { formatDisplayTimestamp } from '../utils/socAnalytics';

interface AgentFleetPanelProps {
  systemStatus: SystemStatus;
  canMutate?: boolean;
  onToast?: (msg: string, tone?: 'success' | 'info' | 'warning' | 'error') => void;
}

function statusPillClass(status: string): string {
  switch (status.toLowerCase()) {
    case 'online':
    case 'running':
      return 'bg-status-operational/15 text-status-operational';
    case 'degraded':
    case 'not_installed':
    case 'unknown':
      return 'bg-severity-medium/15 text-severity-medium';
    default:
      return 'bg-severity-critical/15 text-severity-critical';
  }
}

export const AgentFleetPanel: React.FC<AgentFleetPanelProps> = ({
  systemStatus,
  canMutate = false,
  onToast,
}) => {
  const isConnected = systemStatus.connectionState === 'connected';
  const [agents, setAgents] = useState<AgentHealthStatus[]>([]);
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(false);
  const [unsupported, setUnsupported] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAgents = useCallback(async () => {
    if (!isConnected) {
      setAgents([]);
      return;
    }
    setLoading(true);
    setError(null);
    const res = await fetchAgentHealthApi();
    setLoading(false);
    if (res.statusCode === 404) {
      setUnsupported(true);
      setAgents([]);
      return;
    }
    setUnsupported(false);
    if (res.error) {
      setError(res.error);
      return;
    }
    setAgents(res.data);
  }, [isConnected]);

  useEffect(() => {
    void loadAgents();
  }, [loadAgents]);

  const handleCheckStale = async () => {
    if (!canMutate || checking) return;
    setChecking(true);
    const res = await checkStaleAgentsApi();
    setChecking(false);
    if (res.error || !res.data) {
      onToast?.(res.error || 'Failed to check stale heartbeats.', 'error');
      return;
    }
    setAgents(res.data.agents);
    if (res.data.newly_offline_alerts > 0) {
      onToast?.(
        `Raised ${res.data.newly_offline_alerts} critical anti-tamper alert(s) for offline host(s).`,
        'warning'
      );
    } else {
      onToast?.(`Checked ${res.data.total_agents} endpoint(s) — no new missed heartbeats.`, 'success');
    }
  };

  const onlineCount = agents.filter((a) => a.overall_status === 'online').length;
  const degradedCount = agents.filter((a) => a.overall_status === 'degraded').length;
  const offlineCount = agents.filter((a) => a.overall_status === 'offline').length;

  return (
    <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-[16px] font-semibold text-text-primary">
            Connected Endpoints &amp; Anti-Tamper Heartbeats
          </h2>
          <p className="text-[12px] text-text-secondary mt-0.5">
            Monitors every enrolled PC for stopped Wazuh/Suricata/forwarder services, cleared logs (Event 1102), or missed check-ins.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <button
            type="button"
            disabled={!isConnected || loading || unsupported}
            onClick={() => void loadAgents()}
            className="px-3 py-1.5 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover font-mono text-[11px] font-semibold text-text-primary transition-colors disabled:opacity-50"
          >
            {loading ? 'Refreshing...' : 'Refresh Fleet'}
          </button>
          <button
            type="button"
            disabled={!isConnected || !canMutate || checking || unsupported}
            onClick={() => void handleCheckStale()}
            title={
              !canMutate
                ? 'Sign in as Analyst or Admin to trigger an anti-tamper heartbeat sweep.'
                : 'Check all enrolled PCs for missed heartbeats and raise critical alerts.'
            }
            className="px-3 py-1.5 rounded-lg bg-primary text-on-primary hover:bg-secondary font-mono text-[11px] font-semibold transition-colors disabled:opacity-50"
          >
            {checking ? 'Checking...' : 'Run Anti-Tamper Check'}
          </button>
        </div>
      </div>

      {!isConnected ? (
        <div className="p-3.5 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
          Connect to your FastAPI backend to view enrolled office PCs and heartbeat alerts.
        </div>
      ) : unsupported ? (
        <div className="p-3.5 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
          Deploy the latest backend to enable /api/agents/health and /api/agents/heartbeat anti-tamper monitoring.
        </div>
      ) : error ? (
        <div className="p-3.5 rounded-lg bg-severity-critical/10 border border-severity-critical/30 font-mono text-[11px] text-severity-critical">
          Failed to load endpoint fleet status: {error}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-3 gap-3">
            <div className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50">
              <div className="font-mono text-[10px] text-text-muted uppercase">Online</div>
              <div className="font-mono text-[20px] font-bold text-status-operational tabular-nums">
                {onlineCount}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50">
              <div className="font-mono text-[10px] text-text-muted uppercase">Degraded</div>
              <div className="font-mono text-[20px] font-bold text-severity-medium tabular-nums">
                {degradedCount}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50">
              <div className="font-mono text-[10px] text-text-muted uppercase">Offline / Tamper</div>
              <div className="font-mono text-[20px] font-bold text-severity-critical tabular-nums">
                {offlineCount}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-border-subtle/60">
            <table className="w-full text-left text-[12px]">
              <thead>
                <tr className="bg-surface-container-low font-mono text-[11px] text-text-muted uppercase">
                  <th className="py-2.5 px-3">Host</th>
                  <th className="py-2.5 px-3">Wazuh</th>
                  <th className="py-2.5 px-3">Suricata</th>
                  <th className="py-2.5 px-3">Forwarder</th>
                  <th className="py-2.5 px-3">Wi-Fi / IP</th>
                  <th className="py-2.5 px-3">Last Seen</th>
                  <th className="py-2.5 px-3 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle/50 font-mono text-[11px]">
                {agents.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-6 px-3 text-center text-text-muted">
                      No endpoints enrolled yet. Run docs/active-response/trailguard-agent-heartbeat.ps1 or install-trailguard-endpoint.ps1 on your PCs.
                    </td>
                  </tr>
                ) : (
                  agents.map((agent) => (
                    <tr key={agent.host} className="hover:bg-surface-hover/50">
                      <td className="py-2.5 px-3 text-text-primary font-semibold">
                        {agent.host}
                        {agent.agent_id && (
                          <span className="text-text-muted font-normal ml-1.5">#{agent.agent_id}</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded uppercase text-[10px] font-semibold ${statusPillClass(agent.wazuh_status)}`}>
                          {agent.wazuh_status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded uppercase text-[10px] font-semibold ${statusPillClass(agent.suricata_status)}`}>
                          {agent.suricata_status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded uppercase text-[10px] font-semibold ${statusPillClass(agent.forwarder_status)}`}>
                          {agent.forwarder_status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-text-secondary">
                        {agent.wifi_ip || '—'}
                      </td>
                      <td className="py-2.5 px-3 text-text-muted tabular-nums">
                        {formatDisplayTimestamp(agent.last_seen_at)} ({agent.seconds_since_heartbeat}s ago)
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        <span className={`px-2 py-0.5 rounded uppercase text-[10px] font-semibold ${statusPillClass(agent.overall_status)}`}>
                          {agent.overall_status}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
