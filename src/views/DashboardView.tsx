import React, { useMemo, useState } from 'react';
import {
  AlertEvent,
  CapabilityStatusItem,
  DashboardMetrics,
  DataOrigin,
  Incident,
  NavSection,
  Severity,
  SystemStatus,
  TimeRangeFilter,
} from '../types/soc';
import { filterAlertsByTimeRange } from '../utils/socAnalytics';
import { CapabilityStatusPanel } from '../components/CapabilityStatusPanel';

interface DashboardViewProps {
  alerts: AlertEvent[];
  incidents: Incident[];
  metrics: DashboardMetrics;
  systemStatus: SystemStatus;
  isLoading: boolean;
  apiError: string | null;
  alertsError?: string | null;
  alertsOrigin?: DataOrigin;
  incidentsOrigin?: DataOrigin;
  timeRange: TimeRangeFilter;
  onChangeTimeRange: (range: TimeRangeFilter) => void;
  bannerDismissed: boolean;
  onDismissBanner: () => void;
  onReconnectApi: () => void;
  onRefreshTelemetry: () => void;
  onRetryAlerts?: () => void;
  onNavigate: (section: NavSection) => void;
  onFilterAlertsBySeverity: (severity: Severity | 'all') => void;
  onSelectIncident: (incidentId: string) => void;
  authSupported?: boolean;
  onOpenAuth?: () => void;
  onInspectAlert: (alertId: string) => void;
  capabilities?: CapabilityStatusItem[];
  lastSuccessfulSync?: string | null;
}

const TIME_RANGES: Array<{ id: TimeRangeFilter; label: string }> = [
  { id: '1h', label: '1h' },
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
];

export const DashboardView: React.FC<DashboardViewProps> = ({
  alerts,
  incidents,
  metrics,
  systemStatus,
  isLoading,
  apiError,
  alertsError = null,
  alertsOrigin,
  incidentsOrigin,
  timeRange,
  onChangeTimeRange,
  bannerDismissed,
  onDismissBanner,
  onReconnectApi,
  onRefreshTelemetry,
  onRetryAlerts,
  onNavigate,
  onFilterAlertsBySeverity,
  onSelectIncident,
  authSupported = false,
  onOpenAuth,
  onInspectAlert,
  capabilities = [],
  lastSuccessfulSync = null,
}) => {
  const effectiveAlertsOrigin = alertsOrigin ?? metrics.dataOrigin;
  const [refreshing, setRefreshing] = useState(false);
  const [hoveredPointIdx, setHoveredPointIdx] = useState<number>(4);
  const [selectedStageId, setSelectedStageId] = useState<string>('correlate');

  const scopedAlerts = useMemo(
    () => filterAlertsByTimeRange(alerts, timeRange),
    [alerts, timeRange]
  );

  const openIncidents = incidents.filter((i) => i.status !== 'resolved');
  const isBackendConnected = systemStatus.connectionState === 'connected';
  const isAuthError = Boolean(
    apiError && /\b401\b|auth_required|invalid_token|unauthorized/i.test(apiError)
  );

  const pipelineStages = useMemo(() => {
    const ingestConnected = isBackendConnected && systemStatus.database === 'connected';
    const alertsSynced = isBackendConnected && effectiveAlertsOrigin === 'backend' && !alertsError;
    const incidentsSynced = isBackendConnected && (incidentsOrigin ?? 'none') === 'backend';
    const aiTool = systemStatus.tools.find((t) => t.name.includes('AI'));
    const soarCap = capabilities.find((c) => c.id === 'soar');
    return [
      {
        id: 'collect',
        label: 'Collect',
        status: ingestConnected ? 'OPERATIONAL' : isBackendConnected ? 'DEGRADED' : 'UNAVAILABLE',
        icon: 'sensors',
        colorClass: ingestConnected
          ? 'text-primary bg-surface-container-high shadow-[0_0_12px_rgba(70,239,207,0.3)]'
          : 'text-severity-medium bg-surface-container',
        statusClass: ingestConnected ? 'text-status-operational' : 'text-severity-medium',
        detail: ingestConnected
          ? `Connected to ${systemStatus.apiBaseUrl} collecting normalized SecurityEvent payloads.`
          : 'Backend disconnected — no live SecurityEvent records are available.',
      },
      {
        id: 'normalize',
        label: 'Normalize',
        status: !isBackendConnected ? 'UNAVAILABLE' : alertsSynced ? 'OPERATIONAL' : 'DEGRADED',
        icon: 'database',
        colorClass: alertsSynced
          ? 'text-primary bg-surface-container-high'
          : 'text-text-muted bg-surface-container',
        statusClass: alertsSynced ? 'text-status-operational' : 'text-severity-medium',
        detail: isBackendConnected
          ? `Validating ${metrics.totalEvents} scoped events against SecurityEvent schema (low/medium/high/critical).`
          : 'Schema normalization requires an active FastAPI backend connection.',
      },
      {
        id: 'detect',
        label: 'Detect',
        status: !isBackendConnected ? 'UNAVAILABLE' : alertsSynced ? `${metrics.totalAlerts} ALERTS` : 'DEGRADED',
        icon: 'fingerprint',
        colorClass: alertsSynced
          ? 'text-primary bg-surface-container-high'
          : 'text-text-muted bg-surface-container',
        statusClass: alertsSynced ? 'text-status-operational' : 'text-severity-medium',
        detail: isBackendConnected
          ? `${metrics.severityCounts.critical} critical, ${metrics.severityCounts.high} high, ${metrics.severityCounts.medium} medium, ${metrics.severityCounts.low} low in ${timeRange}.`
          : 'MITRE ATT&CK detection engine is unavailable while backend is disconnected.',
      },
      {
        id: 'correlate',
        label: 'Correlate',
        status: !isBackendConnected ? 'UNAVAILABLE' : incidentsSynced ? `${metrics.activeIncidents} ACTIVE` : 'DEGRADED',
        icon: 'hub',
        colorClass: incidentsSynced
          ? 'text-secondary bg-surface-container-high'
          : 'text-text-muted bg-surface-container',
        statusClass: incidentsSynced ? 'text-secondary' : 'text-severity-medium',
        detail: isBackendConnected
          ? `Grouping related telemetry into ${metrics.activeIncidents} active and ${metrics.resolvedIncidents} resolved incident dossiers.`
          : 'Incident correlation requires an active FastAPI backend connection.',
      },
      {
        id: 'investigate',
        label: 'Investigate',
        status: isBackendConnected
          ? aiTool?.status === 'connected'
            ? systemStatus.ai?.configured
              ? 'HYBRID AI'
              : 'LOCAL SYNTHESIS'
            : 'UNAVAILABLE'
          : 'UNAVAILABLE',
        icon: 'auto_awesome',
        colorClass:
          isBackendConnected && aiTool?.status === 'connected'
            ? 'text-primary bg-surface-container-high'
            : 'text-text-secondary bg-surface-container',
        statusClass:
          isBackendConnected && aiTool?.status === 'connected'
            ? systemStatus.ai?.configured
              ? 'text-status-operational'
              : 'text-severity-high'
            : 'text-text-muted',
        detail:
          isBackendConnected && aiTool?.status === 'connected'
            ? systemStatus.ml
              ? `${systemStatus.ml.model_version} + hybrid rules active via /api/events/{id}/analyze (${systemStatus.ai?.configured ? `AI: ${systemStatus.ai.model}` : 'local deterministic synthesis'}).`
              : 'Hybrid threat investigation active via /api/events/{id}/analyze.'
            : 'Connect the backend to run anomaly scoring and hybrid investigation explanations.',
      },
      {
        id: 'respond',
        label: 'Respond',
        status: !isBackendConnected
          ? 'UNAVAILABLE'
          : soarCap?.state === 'operational'
            ? 'SOAR READY'
            : soarCap?.state === 'auth_required'
              ? 'AUTH REQUIRED'
              : soarCap?.state === 'degraded'
                ? 'DEGRADED'
                : 'UNAVAILABLE',
        icon: 'shield',
        colorClass:
          soarCap?.state === 'operational'
            ? 'text-primary bg-surface-container-high'
            : 'text-text-muted bg-surface-container',
        statusClass:
          soarCap?.state === 'operational'
            ? 'text-status-operational'
            : soarCap?.state === 'auth_required' || soarCap?.state === 'degraded'
              ? 'text-severity-medium'
              : 'text-text-muted',
        detail:
          soarCap?.detail ??
          'Tiered SOAR active response: Admin approval and rollback enforced server-side in /api/soar/*.',
      },
    ];
  }, [isBackendConnected, effectiveAlertsOrigin, alertsError, incidentsOrigin, systemStatus, metrics, timeRange, capabilities]);

  const activeStage =
    pipelineStages.find((s) => s.id === selectedStageId) ?? pipelineStages[3];

  const series = metrics.timelineSeries;
  const safeHoveredIdx = Math.min(hoveredPointIdx, Math.max(0, series.length - 1));
  const hoveredPoint = series[safeHoveredIdx] ?? {
    x: 0,
    y: 165,
    label: 'Now',
    count: 0,
    rate: '0 alerts',
    isSpike: false,
  };

  const linePath = useMemo(() => {
    if (series.length === 0) return 'M 0,165 L 600,165';
    return series.map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x},${pt.y}`).join(' ');
  }, [series]);

  const areaPath = useMemo(() => {
    if (series.length === 0) return 'M 0,165 L 600,165 L 600,175 L 0,175 Z';
    return `${linePath} L ${series[series.length - 1].x},175 L ${series[0].x},175 Z`;
  }, [linePath, series]);

  const sevBreakdown = [
    {
      key: 'critical' as const,
      label: 'Critical',
      dotClass: 'bg-severity-critical',
      count: metrics.critical_alerts ?? metrics.severityCounts.critical,
    },
    {
      key: 'high' as const,
      label: 'High',
      dotClass: 'bg-severity-high',
      count: metrics.high_alerts ?? metrics.severityCounts.high,
    },
    {
      key: 'medium' as const,
      label: 'Medium',
      dotClass: 'bg-severity-medium',
      count: metrics.medium_alerts ?? metrics.severityCounts.medium,
    },
    {
      key: 'low' as const,
      label: 'Low',
      dotClass: 'bg-severity-low',
      count: metrics.low_alerts ?? metrics.severityCounts.low,
    },
  ].map((meta) => {
    const seg = metrics.donutSegments.find((d) => d.severity === meta.key);
    return {
      ...meta,
      pct: seg?.pct ?? '0.0%',
      dashOffset: seg?.dashOffset ?? 301.59,
    };
  });

  const handleRefresh = () => {
    if (isLoading || refreshing) return;
    setRefreshing(true);
    onRefreshTelemetry();
    setTimeout(() => setRefreshing(false), 550);
  };

  return (
    <div className="p-6 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      {/* Top Header Area: Eyebrow, Title & Time/Refresh Controls */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
        <div className="flex flex-col">
          <div className="flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-primary shadow-[0_0_8px_#46efcf]" />
            <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-[0.08em]">
              SECURITY OPERATIONS CENTER <span className="text-text-muted">/</span> TELEMETRY OVERVIEW
            </span>
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            Security overview
          </h1>
          <p className="text-[14px] leading-[20px] text-text-secondary">
            {metrics.dataOrigin === 'backend'
              ? 'Live FastAPI security posture calculated from normalized telemetry alerts and incident records.'
              : 'Backend disconnected. No telemetry or incident data is currently displayed.'}
          </p>
        </div>

        <div className="flex flex-wrap lg:flex-nowrap items-center gap-2 self-start lg:self-end shrink-0">
          {/* Functional Dashboard Time Filter */}
          <div
            role="group"
            aria-label="Dashboard time range filter"
            className="inline-flex items-center rounded-lg bg-surface-card border border-border-subtle p-0.5 shrink-0"
          >
            {TIME_RANGES.map((r) => {
              const active = timeRange === r.id;
              return (
                <button
                  key={r.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onChangeTimeRange(r.id)}
                  className={`px-2.5 py-1 rounded-md font-mono text-[11px] font-semibold transition-colors ${
                    active
                      ? 'bg-primary text-on-primary'
                      : 'text-text-secondary hover:text-text-primary'
                  }`}
                >
                  {r.label}
                </button>
              );
            })}
          </div>

          <div
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full shrink-0 whitespace-nowrap ${
              metrics.dataOrigin === 'backend'
                ? 'bg-status-operational/10'
                : 'bg-severity-medium/10'
            }`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                metrics.dataOrigin === 'backend'
                  ? 'bg-status-operational animate-pulse'
                  : 'bg-severity-medium'
              }`}
            />
            <span
              className={`font-mono text-[11px] font-medium ${
                metrics.dataOrigin === 'backend'
                  ? 'text-status-operational'
                  : 'text-severity-medium'
              }`}
            >
              {metrics.dataOrigin === 'backend' ? 'LIVE BACKEND' : 'NO LIVE DATA'}
            </span>
          </div>

          <button
            type="button"
            onClick={handleRefresh}
            disabled={isLoading || refreshing}
            aria-busy={isLoading || refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface-card border border-border-subtle hover:bg-surface-hover text-text-secondary hover:text-text-primary transition-all duration-150 shrink-0 whitespace-nowrap disabled:opacity-60 disabled:cursor-not-allowed"
          >
            <span
              className={`material-symbols-outlined text-[16px] transition-transform duration-500 ${
                refreshing || isLoading ? 'rotate-180 text-primary' : ''
              }`}
            >
              sync
            </span>
            <span className="font-mono text-[11px]">
              {isLoading || refreshing ? 'Refreshing...' : 'Refresh'}
            </span>
          </button>
        </div>
      </div>

      {/* Backend Connection & Provenance Notice */}
      {!bannerDismissed && (!isBackendConnected || apiError) && (
        <div
          className={`relative overflow-hidden rounded-xl p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 border ${
            isBackendConnected
              ? 'bg-severity-high/10 border-severity-high/30'
              : 'bg-severity-medium/10 border-severity-medium/25'
          }`}
        >
          <div className="flex items-center gap-2 min-w-0">
            <div
              className={`p-1 rounded flex items-center justify-center shrink-0 ${
                isBackendConnected ? 'bg-severity-high/20' : 'bg-severity-medium/20'
              }`}
            >
              <span
                className={`material-symbols-outlined text-[18px] ${
                  isBackendConnected ? 'text-severity-high' : 'text-severity-medium'
                }`}
              >
                {isBackendConnected ? 'warning' : 'cloud_off'}
              </span>
            </div>
            <div className="flex flex-col min-w-0">
              <span
                className={`font-mono text-[11px] font-semibold truncate ${
                  isBackendConnected ? 'text-severity-high' : 'text-severity-medium'
                }`}
              >
                {isBackendConnected
                  ? `Backend reachable with partial endpoint error (${apiError}). Failed sections show no records.`
                  : `FastAPI backend disconnected (${apiError ?? 'VITE_API_BASE_URL unset'}). No live data is displayed.`}
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {isAuthError && authSupported && onOpenAuth && (
              <button
                type="button"
                onClick={onOpenAuth}
                className="px-3 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
              >
                Sign In
              </button>
            )}
            <button
              type="button"
              onClick={onDismissBanner}
              className="px-2.5 py-1 rounded bg-surface-card hover:bg-surface-hover text-text-secondary hover:text-text-primary font-mono text-[11px] transition-colors"
            >
              Dismiss
            </button>
            <button
              type="button"
              onClick={onReconnectApi}
              className="px-3 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
            >
              {isBackendConnected ? 'Retry Sync' : 'Check /health'}
            </button>
          </div>
        </div>
      )}

      {/* Metric Cards Grid (4 Columns) — Calculated strictly from DashboardMetrics */}
      {isLoading && alerts.length === 0 && incidents.length === 0 && metrics.total_alerts === 0 ? (
        <div
          aria-busy="true"
          aria-label="Loading dashboard metrics"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4"
        >
          {[0, 1, 2, 3].map((idx) => (
            <div
              key={idx}
              className="h-36 rounded-xl bg-surface-card border border-border-subtle/70 p-5 animate-pulse flex flex-col justify-between"
            >
              <div className="h-3 w-24 rounded bg-surface-container-high" />
              <div className="h-8 w-16 rounded bg-surface-container-high" />
              <div className="h-3 w-36 rounded bg-surface-container" />
            </div>
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {/* Metric 1: Total Alerts */}
          <button
            type="button"
            onClick={() => onFilterAlertsBySeverity('all')}
            className="group relative rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between overflow-hidden hover:bg-surface-hover transition-all duration-200 text-left"
          >
            <div className="flex items-center justify-between mb-3 w-full">
              <span className="text-[12px] text-text-secondary">
                Total alerts ({timeRange})
              </span>
              <div className="w-8 h-8 rounded-lg bg-surface-container-low flex items-center justify-center text-secondary">
                <span className="material-symbols-outlined text-[18px]">notifications</span>
              </div>
            </div>
            <div className="flex items-baseline gap-2 mb-1">
              <span className="text-[32px] leading-[40px] text-text-primary tracking-tight font-bold tabular-nums">
                {metrics.total_alerts.toLocaleString()}
              </span>
              <span className="font-mono text-[11px] font-medium text-primary">
                {metrics.dataOrigin === 'backend' ? 'Backend' : 'No Live Data'}
              </span>
            </div>
            <div className="pt-2 flex items-center justify-between text-text-muted font-mono text-[11px] w-full">
              <span>Total events ({metrics.total_events.toLocaleString()})</span>
              <span className="text-text-secondary tabular-nums">{metrics.anomaliesScored} scored</span>
            </div>
          </button>

          {/* Metric 2: Critical & High Threats */}
          <button
            type="button"
            onClick={() => onFilterAlertsBySeverity('critical')}
            className="group relative rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between overflow-hidden hover:bg-surface-hover transition-all duration-200 text-left"
          >
            <div className="flex items-center justify-between mb-3 w-full">
              <span className="text-[12px] text-text-secondary">
                Critical alerts
              </span>
              <div className="w-8 h-8 rounded-lg bg-severity-critical/10 flex items-center justify-center text-severity-critical">
                <span className="material-symbols-outlined text-[18px]">error_outline</span>
              </div>
            </div>
            <div className="flex items-baseline gap-2 mb-1">
              <span className="text-[32px] leading-[40px] text-text-primary tracking-tight font-bold tabular-nums">
                {metrics.critical_alerts}
              </span>
              <span className="font-mono text-[11px] font-medium text-severity-high">
                +{metrics.high_alerts} High
              </span>
            </div>
            <div className="pt-2 flex items-center justify-between gap-2 text-text-muted font-mono text-[11px] w-full">
              <span className="truncate tabular-nums">
                {metrics.medium_alerts} Med · {metrics.low_alerts} Low
              </span>
              <span className="text-severity-critical whitespace-nowrap shrink-0">View Critical &rarr;</span>
            </div>
          </button>

          {/* Metric 3: Active Incidents */}
          <button
            type="button"
            onClick={() => onNavigate('incidents')}
            className="group relative rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between overflow-hidden hover:bg-surface-hover transition-all duration-200 text-left"
          >
            <div className="flex items-center justify-between mb-3 w-full">
              <span className="text-[12px] text-text-secondary">Active incidents</span>
              <div className="w-8 h-8 rounded-lg bg-severity-high/10 flex items-center justify-center text-severity-high">
                <span className="material-symbols-outlined text-[18px]">emergency</span>
              </div>
            </div>
            <div className="flex items-baseline gap-2 mb-1">
              <span className="text-[32px] leading-[40px] text-text-primary tracking-tight font-bold tabular-nums">
                {metrics.activeIncidents}
              </span>
              <span className="font-mono text-[11px] font-medium text-severity-high">
                Open / Triage
              </span>
            </div>
            <div className="pt-2 flex items-center justify-between text-text-muted font-mono text-[11px] w-full">
              <span>Mean time to triage</span>
              <span className="text-text-secondary tabular-nums">{metrics.meanTimeToTriage}</span>
            </div>
          </button>

          {/* Metric 4: Resolved Incidents */}
          <button
            type="button"
            onClick={() => onNavigate('incidents')}
            className="group relative rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between overflow-hidden hover:bg-surface-hover transition-all duration-200 text-left"
          >
            <div className="flex items-center justify-between mb-3 w-full">
              <span className="text-[12px] text-text-secondary">Resolved incidents</span>
              <div className="w-8 h-8 rounded-lg bg-severity-low/10 flex items-center justify-center text-severity-low">
                <span className="material-symbols-outlined text-[18px]">verified_user</span>
              </div>
            </div>
            <div className="flex items-baseline gap-2 mb-1">
              <span className="text-[32px] leading-[40px] text-text-primary tracking-tight font-bold tabular-nums">
                {metrics.resolvedIncidents}
              </span>
              <span className="font-mono text-[11px] font-medium text-severity-low">
                {metrics.suppressionRatePct}% suppressed
              </span>
            </div>
            <div className="pt-2 flex items-center justify-between text-text-muted font-mono text-[11px] w-full">
              <span>False-positive noise</span>
              <span className="text-text-secondary tabular-nums">{metrics.suppressedCount} events</span>
            </div>
          </button>
        </div>
      )}

      {/* Main Analytics Grid: Timeline Chart & Severity Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Alert Activity Stream Area Chart (7 Cols) */}
        <div className="lg:col-span-7 rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3 gap-2">
            <div className="flex flex-col">
              <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary tracking-tight">
                Alert activity
              </h2>
              <span className="font-mono text-[10px] font-semibold tracking-[0.08em] text-text-muted uppercase">
                EVENT BUCKETS · WINDOW {timeRange.toUpperCase()} (
                {metrics.dataOrigin === 'backend' ? 'LIVE' : 'NO LIVE DATA'})
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="hidden sm:inline-block font-mono text-[11px] text-text-secondary bg-surface-container-low px-2.5 py-1 rounded tabular-nums">
                {hoveredPoint.label}: <strong className="text-primary">{hoveredPoint.rate}</strong>
              </span>
            </div>
          </div>

          {isLoading ? (
            <div
              aria-busy="true"
              aria-label="Loading alert activity chart"
              className="h-56 rounded-lg bg-surface-container-low animate-pulse p-4 flex flex-col justify-end gap-3"
            >
              <div className="flex items-end gap-3 h-36">
                {[38, 62, 48, 82, 95, 58].map((h, i) => (
                  <div
                    key={i}
                    className="flex-1 rounded-t bg-surface-container-high"
                    style={{ height: `${h}%` }}
                  />
                ))}
              </div>
              <div className="h-3 w-full rounded bg-surface-container" />
            </div>
          ) : metrics.total_alerts === 0 ? (
            <div className="h-56 flex flex-col items-center justify-center gap-2 text-center bg-surface-container-low rounded-lg px-4">
              <span className="material-symbols-outlined text-[28px] text-text-muted">
                timeline
              </span>
              <p className="text-[13px] font-medium text-text-primary">
                {metrics.dataOrigin === 'backend'
                  ? `No alerts reported by backend in the ${timeRange} window`
                  : `No alerts recorded in the ${timeRange} window`}
              </p>
              {timeRange !== '7d' ? (
                <button
                  type="button"
                  onClick={() => onChangeTimeRange('7d')}
                  className="font-mono text-[11px] text-primary hover:underline"
                >
                  Expand to 7d window
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleRefresh}
                  className="font-mono text-[11px] text-primary hover:underline"
                >
                  Refresh telemetry
                </button>
              )}
            </div>
          ) : (
            <>
              <div className="relative w-full h-56 pt-1">
                <svg
                  className="w-full h-full overflow-visible"
                  preserveAspectRatio="none"
                  viewBox="0 0 600 180"
                  role="img"
                  aria-label="Alert activity timeline chart"
                >
                  <defs>
                    <linearGradient id="streamGradient" x1="0" x2="0" y1="0" y2="1">
                      <stop offset="0%" stopColor="var(--tg-primary)" stopOpacity="0.28" />
                      <stop offset="65%" stopColor="var(--tg-primary)" stopOpacity="0.08" />
                      <stop offset="100%" stopColor="var(--tg-primary)" stopOpacity="0" />
                    </linearGradient>
                  </defs>
                  <line
                    x1="0"
                    y1="50"
                    x2="600"
                    y2="50"
                    stroke="var(--tg-border-subtle)"
                    strokeDasharray="4 4"
                    strokeWidth="1"
                  />
                  <line
                    x1="0"
                    y1="108"
                    x2="600"
                    y2="108"
                    stroke="var(--tg-border-subtle)"
                    strokeDasharray="4 4"
                    strokeWidth="1"
                  />
                  <line
                    x1="0"
                    y1="165"
                    x2="600"
                    y2="165"
                    stroke="var(--tg-border-subtle)"
                    strokeWidth="1"
                  />
                  <path d={areaPath} fill="url(#streamGradient)" />
                  <path
                    d={linePath}
                    fill="none"
                    stroke="var(--tg-primary)"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    strokeWidth="2.5"
                  />
                  {series.map((pt, idx) => (
                    <g key={pt.label}>
                      <circle
                        cx={pt.x}
                        cy={pt.y}
                        r={safeHoveredIdx === idx ? 6 : 4}
                        fill="var(--tg-surface-card)"
                        stroke={pt.isSpike ? 'var(--tg-severity-critical)' : 'var(--tg-primary)'}
                        strokeWidth={safeHoveredIdx === idx ? 3 : 2}
                        className="cursor-pointer transition-all focus:outline-none"
                        tabIndex={0}
                        aria-label={`${pt.label}: ${pt.rate}`}
                        onMouseEnter={() => setHoveredPointIdx(idx)}
                        onFocus={() => setHoveredPointIdx(idx)}
                        onClick={() => setHoveredPointIdx(idx)}
                      />
                    </g>
                  ))}
                </svg>
              </div>

              <div className="flex justify-between items-center text-text-muted font-mono text-[11px] pt-1 px-1">
                {series.map((pt, idx) => (
                  <button
                    key={pt.label}
                    type="button"
                    onClick={() => setHoveredPointIdx(idx)}
                    className={`transition-colors ${
                      safeHoveredIdx === idx ? 'text-primary font-semibold' : 'hover:text-text-primary'
                    }`}
                  >
                    {pt.label}
                  </button>
                ))}
              </div>
            </>
          )}
        </div>

        {/* Severity Distribution Donut & Breakdown (5 Cols) */}
        <div className="lg:col-span-5 rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <div className="flex flex-col">
              <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary tracking-tight">
                Severity distribution
              </h2>
              <span className="font-mono text-[10px] font-semibold tracking-[0.08em] text-text-muted uppercase">
                ACTIVE POOL ({metrics.totalAlerts} EVENTS)
              </span>
            </div>
            <span className="font-mono text-[11px] text-text-secondary bg-surface-container-low px-2 py-0.5 rounded uppercase">
              {timeRange}
            </span>
          </div>

          {isLoading ? (
            <div
              aria-busy="true"
              aria-label="Loading severity distribution"
              className="grid grid-cols-1 sm:grid-cols-12 items-center gap-3 my-auto py-4 animate-pulse"
            >
              <div className="sm:col-span-5 flex items-center justify-center">
                <div className="w-36 h-36 rounded-full border-[12px] border-surface-container-high bg-surface-container-low" />
              </div>
              <div className="sm:col-span-7 flex flex-col gap-2">
                {[0, 1, 2, 3].map((i) => (
                  <div key={i} className="h-8 rounded bg-surface-container-low" />
                ))}
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-12 items-center gap-3 my-auto">
              <div className="sm:col-span-5 flex items-center justify-center relative">
                <svg className="w-36 h-36 transform -rotate-90" viewBox="0 0 120 120">
                  <circle
                    cx="60"
                    cy="60"
                    fill="none"
                    r="48"
                    stroke="var(--tg-border-subtle)"
                    strokeWidth="12"
                  />
                  {metrics.total_alerts > 0 &&
                    sevBreakdown.map((seg) =>
                      seg.count > 0 ? (
                        <circle
                          key={seg.key}
                          cx="60"
                          cy="60"
                          fill="none"
                          r="48"
                          stroke={`var(--tg-severity-${seg.key})`}
                          strokeDasharray="301.59"
                          strokeDashoffset={seg.dashOffset}
                          strokeLinecap="butt"
                          strokeWidth="12"
                        />
                      ) : null
                    )}
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                  <span className="text-[20px] leading-[28px] font-bold text-text-primary tabular-nums">
                    {metrics.total_alerts.toLocaleString()}
                  </span>
                  <span className="font-mono text-[10px] font-semibold tracking-[0.08em] text-text-muted uppercase">
                    alerts
                  </span>
                </div>
              </div>

              <div className="sm:col-span-7 flex flex-col gap-2 pl-0 sm:pl-2">
                {sevBreakdown.map((row) => (
                  <button
                    key={row.key}
                    type="button"
                    onClick={() => onFilterAlertsBySeverity(row.key)}
                    className="flex items-center justify-between p-1.5 px-2.5 rounded bg-surface-container-low hover:bg-surface-hover transition-colors text-left"
                  >
                    <div className="flex items-center gap-2">
                      <span className={`w-2.5 h-2.5 rounded-full ${row.dotClass}`} />
                      <span className="text-[12px] text-text-secondary">{row.label}</span>
                    </div>
                    <div className="flex items-center gap-2 tabular-nums">
                      <span className="font-mono text-[11px] text-text-primary font-bold">
                        {row.count.toLocaleString()}
                      </span>
                      <span className="font-mono text-[11px] text-text-muted">{row.pct}</span>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="pt-3 flex items-center justify-between text-text-muted font-mono text-[11px]">
            <span>Updated {metrics.lastUpdated}</span>
            <span className="text-primary">
              {metrics.dataOrigin === 'backend' ? 'FastAPI Aggregated' : 'Client Computed'}
            </span>
          </div>
        </div>
      </div>

      {/* Operational Panels: Active Incidents & Recent Signal Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Active Incidents Panel (6 Cols) */}
        <div className="lg:col-span-6 rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary tracking-tight">
                Incident overview
              </h2>
              <span className="px-1.5 py-0.5 rounded bg-severity-high/15 text-severity-high font-mono text-[11px] font-semibold tabular-nums">
                {openIncidents.length} OPEN
              </span>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('incidents')}
              className="group flex items-center gap-1 font-mono text-[11px] text-primary hover:text-primary-fixed transition-colors"
            >
              <span>View all</span>
              <span className="material-symbols-outlined text-[16px] group-hover:translate-x-0.5 transition-transform">
                arrow_forward
              </span>
            </button>
          </div>

          <div className="flex flex-col gap-2">
            {isLoading ? (
              [0, 1, 2].map((i) => (
                <div key={i} className="h-16 rounded-lg bg-surface-container-low animate-pulse" />
              ))
            ) : incidents.length === 0 ? (
              <div className="p-6 rounded-lg bg-surface-container-low text-center font-mono text-[11px] text-text-muted">
                No incident records currently loaded.
              </div>
            ) : (
              incidents.slice(0, 3).map((inc) => {
                const sevColor =
                  inc.severity === 'critical'
                    ? 'text-severity-critical bg-severity-critical/15'
                    : inc.severity === 'high'
                      ? 'text-severity-high bg-severity-high/15'
                      : inc.severity === 'low'
                        ? 'text-severity-low bg-severity-low/15'
                        : 'text-severity-medium bg-severity-medium/15';
                const idColor =
                  inc.severity === 'critical'
                    ? 'text-severity-critical'
                    : inc.severity === 'high'
                      ? 'text-severity-high'
                      : inc.severity === 'low'
                        ? 'text-severity-low'
                        : 'text-severity-medium';
                return (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => onSelectIncident(inc.id)}
                    className="group p-3 rounded-lg bg-surface-container-low hover:bg-surface-hover flex flex-col gap-1 transition-colors cursor-pointer text-left"
                  >
                    <div className="flex items-center justify-between gap-2 w-full">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className={`font-mono text-[11px] font-bold shrink-0 ${idColor}`}>
                          {inc.id}
                        </span>
                        <span className="w-1 h-1 rounded-full bg-text-muted shrink-0" />
                        <span className="text-[12px] text-text-primary font-medium truncate">
                          {inc.shortTitle}
                        </span>
                      </div>
                      <span
                        className={`px-1.5 py-0.5 rounded font-mono text-[11px] shrink-0 uppercase ${sevColor}`}
                      >
                        {inc.severity}
                      </span>
                    </div>
                    <div className="flex items-center justify-between text-text-muted font-mono text-[11px] mt-1 w-full">
                      <div className="flex items-center gap-2 truncate">
                        <span className="flex items-center gap-1 text-text-secondary">
                          <span className="material-symbols-outlined text-[14px]">dns</span>
                          {inc.primaryHost}
                        </span>
                        <span>·</span>
                        <span>{inc.statusLabel}</span>
                      </div>
                      <span className="text-text-muted shrink-0">{inc.timeLabel}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>

          <div className="pt-3 flex items-center justify-between text-text-muted font-mono text-[11px]">
            <span>{openIncidents.length} active · {metrics.resolvedIncidents} resolved</span>
            <span className="text-primary font-medium">
              {(incidentsOrigin ?? incidents[0]?.dataOrigin ?? 'none') === 'backend'
                ? 'Backend Synced'
                : 'No Live Incident Data'}
            </span>
          </div>
        </div>

        {/* Recent Security Activity Panel (6 Cols) — Driven by scopedAlerts */}
        <div className="lg:col-span-6 rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary tracking-tight">
                Recent security activity
              </h2>
              <span className="font-mono text-[10px] font-semibold tracking-[0.08em] text-text-muted uppercase">
                LATEST EVENTS ({timeRange.toUpperCase()})
              </span>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('threat-detection')}
              className="group flex items-center gap-1 font-mono text-[11px] text-primary hover:text-primary-fixed transition-colors"
            >
              <span>All alerts</span>
              <span className="material-symbols-outlined text-[16px] group-hover:translate-x-0.5 transition-transform">
                arrow_forward
              </span>
            </button>
          </div>

          <div className="flex flex-col gap-2">
            {isLoading ? (
              <div
                aria-busy="true"
                aria-label="Loading recent security activity"
                className="flex flex-col gap-2"
              >
                {[0, 1, 2].map((i) => (
                  <div key={i} className="h-20 rounded-lg bg-surface-container-low animate-pulse" />
                ))}
              </div>
            ) : alertsError && (isBackendConnected || scopedAlerts.length === 0) ? (
              <div
                role="alert"
                className="p-5 rounded-lg bg-severity-high/10 border border-severity-high/30 flex flex-col items-center text-center gap-2"
              >
                <span className="material-symbols-outlined text-[24px] text-severity-high">
                  error_outline
                </span>
                <p className="text-[13px] font-semibold text-text-primary">
                  Unable to load recent security activity
                </p>
                <p className="font-mono text-[11px] text-text-secondary max-w-md break-words">
                  {alertsError}
                </p>
                <button
                  type="button"
                  onClick={onRetryAlerts ?? onRefreshTelemetry}
                  className="mt-1 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
                >
                  <span className="material-symbols-outlined text-[14px]">refresh</span>
                  <span>Retry Activity</span>
                </button>
              </div>
            ) : (
              <>
                {alertsError && !isBackendConnected && scopedAlerts.length > 0 && (
                  <div
                    role="alert"
                    className="p-2.5 rounded-lg bg-severity-medium/10 border border-severity-medium/25 flex items-center justify-between gap-2"
                  >
                    <span className="font-mono text-[11px] text-severity-medium truncate">
                      Backend activity unavailable ({alertsError}) · No fallback data is displayed
                    </span>
                    <button
                      type="button"
                      onClick={onRetryAlerts ?? onRefreshTelemetry}
                      className="px-2 py-1 rounded bg-primary text-on-primary font-mono text-[10px] font-semibold shrink-0 hover:bg-secondary transition-colors"
                    >
                      Retry
                    </button>
                  </div>
                )}

                {scopedAlerts.length === 0 ? (
                  <div className="p-6 rounded-lg bg-surface-container-low text-center flex flex-col items-center gap-2 font-mono text-[11px] text-text-muted">
                    <span>
                      {effectiveAlertsOrigin === 'backend'
                        ? alerts.length > 0
                          ? `Backend connected · 0 activity records in the ${timeRange} window.`
                          : 'No recent security activity returned by the backend (/api/alerts).'
                        : `No security events found within ${timeRange}.`}
                    </span>
                    <div className="flex items-center gap-3">
                      {timeRange !== '7d' && alerts.length > 0 && (
                        <button
                          type="button"
                          onClick={() => onChangeTimeRange('7d')}
                          className="text-primary hover:underline"
                        >
                          Expand to 7d window
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={onRetryAlerts ?? onRefreshTelemetry}
                        className="text-primary hover:underline"
                      >
                        Refresh activity
                      </button>
                    </div>
                  </div>
                ) : (
                  scopedAlerts.slice(0, 3).map((ev) => {
                    const iconWrapClass =
                      ev.severity === 'critical'
                        ? 'text-severity-critical'
                        : ev.severity === 'high'
                          ? 'text-severity-high'
                          : ev.severity === 'medium'
                            ? 'text-severity-medium'
                            : 'text-severity-low';
                    const sevBadgeClass =
                      ev.severity === 'critical'
                        ? 'bg-severity-critical/15 text-severity-critical'
                        : ev.severity === 'high'
                          ? 'bg-severity-high/15 text-severity-high'
                          : ev.severity === 'medium'
                            ? 'bg-severity-medium/15 text-severity-medium'
                            : 'bg-severity-low/15 text-severity-low';
                    const displayStatus =
                      ev.status === 'proposal_staged'
                        ? 'SOAR STAGED'
                        : ev.status === 'false_positive'
                          ? 'SUPPRESSED'
                          : (ev.apiStatus ?? ev.status);
                    return (
                      <button
                        key={ev.event_id}
                        type="button"
                        onClick={() => onInspectAlert(ev.event_id)}
                        className="p-3 rounded-lg bg-surface-container-low hover:bg-surface-hover flex items-start justify-between gap-2 transition-colors text-left"
                      >
                        <div className="flex items-start gap-3 min-w-0">
                          <div
                            className={`w-8 h-8 rounded bg-surface-container flex items-center justify-center shrink-0 mt-0.5 ${iconWrapClass}`}
                          >
                            <span className="material-symbols-outlined text-[18px]">
                              {ev.severity === 'critical'
                                ? 'security_update_warning'
                                : ev.severity === 'high'
                                  ? 'warning'
                                  : 'policy'}
                            </span>
                          </div>
                          <div className="flex flex-col min-w-0 gap-0.5">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span className="text-[12px] text-text-primary font-medium truncate">
                                {ev.event_type}
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded font-mono text-[9px] font-bold uppercase shrink-0 ${sevBadgeClass}`}
                              >
                                {ev.severity}
                              </span>
                              <span className="px-1.5 py-0.5 rounded bg-surface-container text-text-secondary font-mono text-[9px] font-semibold uppercase shrink-0">
                                {displayStatus}
                              </span>
                              {ev.isSimulated && (
                                <span className="px-1 py-0.5 rounded bg-secondary/15 text-secondary font-mono text-[9px] font-semibold uppercase shrink-0">
                                  SIMULATED
                                </span>
                              )}
                            </div>
                            <p className="text-[12px] text-text-secondary line-clamp-1">
                              {ev.description}
                            </p>
                            <span className="font-mono text-[11px] text-text-muted truncate">
                              {ev.alert_id ? `${ev.alert_id} · ` : ''}
                              {ev.event_id} ·{' '}
                              {ev.hasHost === false ? 'Host unavailable' : ev.host} ·{' '}
                              {ev.hasSourceTool === false ? 'Source unavailable' : ev.source_tool}
                            </span>
                          </div>
                        </div>
                        <div className="flex flex-col items-end shrink-0 pl-2 font-mono text-[11px] tabular-nums">
                          <span className="text-text-secondary">{ev.relativeTime}</span>
                          <span className="text-[10px] text-text-muted">{ev.timestamp}</span>
                        </div>
                      </button>
                    );
                  })
                )}
              </>
            )}
          </div>

          <div className="pt-3 flex items-center justify-between text-text-muted font-mono text-[11px]">
            <span>Showing top {Math.min(3, scopedAlerts.length)} of {scopedAlerts.length}</span>
            <span className="text-text-secondary">
              {effectiveAlertsOrigin === 'backend'
                ? alertsError
                  ? 'API Error'
                  : systemStatus.latencyMs !== null
                    ? `FastAPI ${systemStatus.latencyMs}ms`
                    : 'FastAPI /api/alerts'
                : 'No Live Stream'}
            </span>
          </div>
        </div>
      </div>

      {/* Monitoring & Detection Pipeline Status Bar */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="font-mono text-[10px] font-semibold text-text-muted uppercase tracking-wider">
              MONITORING STATUS
            </span>
            <span className="text-text-muted font-mono text-[11px]">· Click a stage to inspect</span>
          </div>
          <div
            className={`flex items-center gap-1.5 px-2 py-0.5 rounded-full self-start sm:self-auto ${
              isBackendConnected ? 'bg-status-operational/10' : 'bg-severity-medium/10'
            }`}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                isBackendConnected ? 'bg-status-operational' : 'bg-severity-medium'
              }`}
            />
            <span
              className={`font-mono text-[11px] font-semibold uppercase ${
                isBackendConnected ? 'text-status-operational' : 'text-severity-medium'
              }`}
            >
              {isBackendConnected ? 'connected' : 'disconnected'}
            </span>
          </div>
        </div>

        <div className="relative py-2 overflow-x-auto">
          <div className="min-w-[640px] flex items-center justify-between relative">
            <div className="absolute top-5 left-6 right-6 h-0.5 bg-border-subtle z-0" />
            <div
              className={`absolute top-5 left-6 h-0.5 bg-gradient-to-r from-primary via-secondary to-primary/40 z-0 ${
                isBackendConnected ? 'w-3/4' : 'w-1/2'
              }`}
            />

            {pipelineStages.map((stage) => {
              const selected = selectedStageId === stage.id;
              return (
                <button
                  key={stage.id}
                  type="button"
                  onClick={() => setSelectedStageId(stage.id)}
                  className={`relative z-10 flex flex-col items-center gap-1.5 px-2 py-1 rounded-lg transition-all ${
                    selected ? 'bg-surface-hover/80' : 'hover:bg-surface-container-low/60'
                  }`}
                >
                  <div
                    className={`w-10 h-10 rounded-full flex items-center justify-center transition-transform ${
                      stage.colorClass
                    } ${selected ? 'scale-105 ring-2 ring-primary/40' : ''}`}
                  >
                    <span className="material-symbols-outlined text-[18px]">{stage.icon}</span>
                  </div>
                  <span className="font-mono text-[11px] text-text-primary font-medium">
                    {stage.label}
                  </span>
                  <span className={`font-mono text-[10px] font-semibold ${stage.statusClass}`}>
                    {stage.status}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="px-3 py-2 rounded-lg bg-surface-container-low flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[12px]">
          <div className="flex items-center gap-2 text-text-secondary">
            <span className="font-mono text-[11px] text-primary font-semibold uppercase">
              [{activeStage.label}]
            </span>
            <span>{activeStage.detail}</span>
          </div>
          <button
            type="button"
            onClick={() =>
              onNavigate(activeStage.id === 'investigate' ? 'ai-investigation' : 'performance')
            }
            className="font-mono text-[11px] text-secondary hover:underline shrink-0 text-left"
          >
            Inspect status &rarr;
          </button>
        </div>
      </div>

      {capabilities.length > 0 && (
        <CapabilityStatusPanel
          capabilities={capabilities}
          compact
          isLoading={isLoading}
          onRefresh={onRefreshTelemetry}
          lastSynced={lastSuccessfulSync ? systemStatus.lastChecked : null}
        />
      )}

      {/* Bottom Provenance Stamp */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-2 pt-1 pb-4 text-text-muted font-mono text-[11px]">
        <div className="flex items-center gap-1.5">
          <span className="material-symbols-outlined text-[16px] text-text-secondary">shield</span>
          <span>TrailGuard · Security Monitoring & Triage</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span>
            {metrics.dataOrigin === 'backend'
              ? `LIVE BACKEND · ${systemStatus.apiBaseUrl}`
              : 'DISCONNECTED · NO LIVE DATA'}
          </span>
          <span
            className={`w-2 h-2 rounded-full ${
              metrics.dataOrigin === 'backend' ? 'bg-status-operational' : 'bg-severity-medium'
            }`}
          />
        </div>
      </div>
    </div>
  );
};
