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
import { getSeverityGuide, SEVERITY_GUIDES } from '../utils/uxHelpers';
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
  userName?: string | null;
  userRole?: string | null;
  onOpenGuide?: () => void;
  onboardingCompleted?: boolean;
  onDismissOnboarding?: () => void;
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
  userName = null,
  userRole = null,
  onOpenGuide,
  onboardingCompleted = true,
  onDismissOnboarding,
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
  const investigationsInProgress = useMemo(() => {
    const activeIncidentInvestigations = incidents.filter(
      (i) => i.status === 'investigating'
    ).length;
    const stagedAlerts = scopedAlerts.filter(
      (a) =>
        a.status === 'proposal_staged' ||
        a.investigationStatus?.toLowerCase() === 'in_progress'
    ).length;
    return activeIncidentInvestigations + stagedAlerts;
  }, [incidents, scopedAlerts]);

  const priorityAlerts = useMemo(
    () =>
      scopedAlerts
        .filter((a) => a.severity === 'critical' || a.severity === 'high')
        .slice(0, 3),
    [scopedAlerts]
  );

  const isBackendConnected = systemStatus.connectionState === 'connected';
  const isAuthError = Boolean(
    apiError && /\b401\b|auth_required|invalid_token|unauthorized/i.test(apiError)
  );

  const overallPosture = useMemo(() => {
    if (!isBackendConnected) {
      return {
        label: 'Backend disconnected',
        detail: 'Live security records are not available until the API reconnects.',
        toneClass: 'text-severity-medium',
        dotClass: 'bg-severity-medium',
      };
    }
    if (metrics.critical_alerts > 0) {
      return {
        label: 'Immediate attention needed',
        detail: `${metrics.critical_alerts} critical alert${metrics.critical_alerts === 1 ? '' : 's'} require${metrics.critical_alerts === 1 ? 's' : ''} review right now.`,
        toneClass: 'text-severity-critical',
        dotClass: 'bg-severity-critical',
      };
    }
    if (metrics.high_alerts > 0 || openIncidents.length > 0) {
      return {
        label: 'Active review recommended',
        detail: `${metrics.high_alerts} high-severity alert${metrics.high_alerts === 1 ? '' : 's'} and ${openIncidents.length} open incident${openIncidents.length === 1 ? '' : 's'}.`,
        toneClass: 'text-severity-high',
        dotClass: 'bg-severity-high',
      };
    }
    return {
      label: 'Normal monitoring',
      detail: 'No critical or high alerts are active in the selected time window.',
      toneClass: 'text-status-operational',
      dotClass: 'bg-status-operational',
    };
  }, [isBackendConnected, metrics.critical_alerts, metrics.high_alerts, openIncidents.length]);

  const formattedNow = useMemo(() => {
    try {
      return new Date().toLocaleString(undefined, {
        weekday: 'short',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
    } catch {
      return '';
    }
  }, [lastSuccessfulSync]);

  const pipelineStages = useMemo(() => {
    const ingestConnected = isBackendConnected && systemStatus.database === 'connected';
    const alertsSynced = isBackendConnected && effectiveAlertsOrigin === 'backend' && !alertsError;
    const incidentsSynced = isBackendConnected && (incidentsOrigin ?? 'none') === 'backend';
    const aiTool = systemStatus.tools.find((t) => t.name.includes('AI'));
    const soarCap = capabilities.find((c) => c.id === 'soar');
    return [
      {
        id: 'collect',
        label: 'Telemetry received',
        status: ingestConnected ? 'Operational' : isBackendConnected ? 'Degraded' : 'Unavailable',
        icon: 'sensors',
        colorClass: ingestConnected
          ? 'text-primary bg-surface-container-high border border-primary/40'
          : 'text-severity-medium bg-surface-container border border-border-subtle',
        statusClass: ingestConnected ? 'text-status-operational' : 'text-severity-medium',
        detail: ingestConnected
          ? `Connected to ${systemStatus.apiBaseUrl} collecting normalized SecurityEvent payloads.`
          : 'Backend disconnected — no live SecurityEvent records are available.',
      },
      {
        id: 'normalize',
        label: 'Normalization',
        status: !isBackendConnected ? 'Unavailable' : alertsSynced ? 'Operational' : 'Degraded',
        icon: 'database',
        colorClass: alertsSynced
          ? 'text-primary bg-surface-container-high border border-primary/30'
          : 'text-text-muted bg-surface-container border border-border-subtle',
        statusClass: alertsSynced ? 'text-status-operational' : 'text-severity-medium',
        detail: isBackendConnected
          ? `Validating ${metrics.totalEvents} scoped events into consistent severity, host, and timestamp fields.`
          : 'Schema normalization requires an active FastAPI backend connection.',
      },
      {
        id: 'detect',
        label: 'Detection',
        status: !isBackendConnected
          ? 'Unavailable'
          : alertsSynced
            ? `${metrics.totalAlerts} alert${metrics.totalAlerts === 1 ? '' : 's'}`
            : 'Degraded',
        icon: 'fingerprint',
        colorClass: alertsSynced
          ? 'text-primary bg-surface-container-high border border-primary/30'
          : 'text-text-muted bg-surface-container border border-border-subtle',
        statusClass: alertsSynced ? 'text-status-operational' : 'text-severity-medium',
        detail: isBackendConnected
          ? `${metrics.severityCounts.critical} critical, ${metrics.severityCounts.high} high, ${metrics.severityCounts.medium} medium, and ${metrics.severityCounts.low} low in ${timeRange}.`
          : 'MITRE ATT&CK detection engine is unavailable while backend is disconnected.',
      },
      {
        id: 'correlate',
        label: 'Correlation',
        status: !isBackendConnected
          ? 'Unavailable'
          : incidentsSynced
            ? `${metrics.activeIncidents} open`
            : 'Degraded',
        icon: 'hub',
        colorClass: incidentsSynced
          ? 'text-secondary bg-surface-container-high border border-secondary/35'
          : 'text-text-muted bg-surface-container border border-border-subtle',
        statusClass: incidentsSynced ? 'text-secondary' : 'text-severity-medium',
        detail: isBackendConnected
          ? `Grouping related telemetry into ${metrics.activeIncidents} active and ${metrics.resolvedIncidents} resolved incident cases.`
          : 'Incident correlation requires an active FastAPI backend connection.',
      },
      {
        id: 'investigate',
        label: 'AI investigation',
        status: isBackendConnected
          ? aiTool?.status === 'connected'
            ? systemStatus.ai?.configured
              ? 'Hybrid AI'
              : 'Rule-based'
            : 'Unavailable'
          : 'Unavailable',
        icon: 'auto_awesome',
        colorClass:
          isBackendConnected && aiTool?.status === 'connected'
            ? 'text-primary bg-surface-container-high border border-primary/30'
            : 'text-text-secondary bg-surface-container border border-border-subtle',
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
        label: 'Handling',
        status: !isBackendConnected
          ? 'Unavailable'
          : soarCap?.state === 'operational'
            ? 'Ready'
            : soarCap?.state === 'auth_required'
              ? 'Sign-in needed'
              : soarCap?.state === 'degraded'
                ? 'Degraded'
                : 'Unavailable',
        icon: 'shield',
        colorClass:
          soarCap?.state === 'operational'
            ? 'text-primary bg-surface-container-high border border-primary/30'
            : 'text-text-muted bg-surface-container border border-border-subtle',
        statusClass:
          soarCap?.state === 'operational'
            ? 'text-status-operational'
            : soarCap?.state === 'auth_required' || soarCap?.state === 'degraded'
              ? 'text-severity-medium'
              : 'text-text-muted',
        detail:
          soarCap?.detail ??
          'Tiered SOAR response: Admin approval and rollback enforced server-side in /api/soar/*.',
      },
    ];
  }, [
    isBackendConnected,
    effectiveAlertsOrigin,
    alertsError,
    incidentsOrigin,
    systemStatus,
    metrics,
    timeRange,
    capabilities,
  ]);

  const activeStage = pipelineStages.find((s) => s.id === selectedStageId) ?? pipelineStages[3];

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

  const sevBreakdown = useMemo(
    () =>
      SEVERITY_GUIDES.map((guide) => {
        const count =
          guide.severity === 'critical'
            ? metrics.critical_alerts ?? metrics.severityCounts.critical
            : guide.severity === 'high'
              ? metrics.high_alerts ?? metrics.severityCounts.high
              : guide.severity === 'medium'
                ? metrics.medium_alerts ?? metrics.severityCounts.medium
                : metrics.low_alerts ?? metrics.severityCounts.low;
        const seg = metrics.donutSegments.find((d) => d.severity === guide.severity);
        return {
          ...guide,
          count,
          pct: seg?.pct ?? '0.0%',
          dashOffset: seg?.dashOffset ?? 301.59,
          dotClass: guide.dotClass,
        };
      }),
    [metrics]
  );

  const handleRefresh = () => {
    if (isLoading || refreshing) return;
    setRefreshing(true);
    onRefreshTelemetry();
    setTimeout(() => setRefreshing(false), 550);
  };

  return (
    <div className="px-4 sm:px-6 py-5 flex flex-col gap-5 max-w-[1720px] mx-auto w-full">
      {/* Welcome & Overview Header */}
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4">
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-text-muted">
            <span className="font-medium text-text-secondary">
              {userName ? `Welcome back, ${userName}` : 'Welcome to TrailGuard'}
            </span>
            {userRole && (
              <>
                <span aria-hidden="true">·</span>
                <span className="capitalize">{userRole} view</span>
              </>
            )}
            {formattedNow && (
              <>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{formattedNow}</span>
              </>
            )}
          </div>
          <h1 className="text-[28px] sm:text-[32px] leading-[36px] sm:leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            Security overview
          </h1>
          <p className="text-[14px] leading-[21px] text-text-secondary max-w-2xl">
            Monitor incoming security events, review high-priority alerts first, and track active
            investigations from one place.
          </p>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1 text-[12px]">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <span className={`w-2 h-2 rounded-full ${overallPosture.dotClass}`} />
              <span className={overallPosture.toneClass}>{overallPosture.label}</span>
            </span>
            <span className="text-text-secondary">{overallPosture.detail}</span>
            {lastSuccessfulSync && (
              <span className="text-text-muted tabular-nums">
                Last sync: {systemStatus.lastChecked}
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 self-start xl:self-end shrink-0">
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
                  className={`px-3 py-1.5 rounded-md text-[12px] font-medium transition-colors min-h-[34px] ${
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

          <button
            type="button"
            onClick={handleRefresh}
            disabled={isLoading || refreshing}
            aria-busy={isLoading || refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-lg bg-surface-card border border-border-subtle hover:bg-surface-hover text-text-secondary hover:text-text-primary text-[12px] font-medium transition-colors shrink-0 disabled:opacity-60 disabled:cursor-not-allowed"
          >
            <span
              className={`material-symbols-outlined text-[16px] transition-transform duration-500 ${
                refreshing || isLoading ? 'rotate-180 text-primary' : ''
              }`}
            >
              sync
            </span>
            <span>{isLoading || refreshing ? 'Refreshing...' : 'Refresh'}</span>
          </button>
        </div>
      </div>

      {/* Non-blocking First-Time Onboarding Card */}
      {!onboardingCompleted && onOpenGuide && (
        <div className="rounded-xl bg-surface-card border border-primary/30 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-primary/15 text-primary flex items-center justify-center shrink-0">
              <span className="material-symbols-outlined text-[20px]">explore</span>
            </div>
            <div className="min-w-0">
              <h2 className="text-[14px] font-semibold text-text-primary">
                New to TrailGuard? Take a quick guided tour
              </h2>
              <p className="text-[13px] text-text-secondary leading-relaxed">
                Learn how alerts, incidents, AI investigations, and approval-gated response actions
                work together in 7 short steps. You can reopen this guide anytime from the Help button.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onOpenGuide}
              className="px-3.5 py-2 rounded-lg bg-primary text-on-primary text-[13px] font-semibold hover:bg-secondary transition-colors whitespace-nowrap"
            >
              Start quick tour
            </button>
            {onDismissOnboarding && (
              <button
                type="button"
                onClick={onDismissOnboarding}
                className="px-3 py-2 rounded-lg bg-surface-container-low text-text-secondary hover:text-text-primary text-[13px] transition-colors whitespace-nowrap"
              >
                Dismiss
              </button>
            )}
          </div>
        </div>
      )}

      {/* Backend Connection & Error Notice */}
      {!bannerDismissed && (!isBackendConnected || apiError) && (
        <div
          role={isBackendConnected ? 'alert' : undefined}
          className={`rounded-xl p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 border ${
            isBackendConnected
              ? 'bg-severity-high/10 border-severity-high/30'
              : 'bg-severity-medium/10 border-severity-medium/25'
          }`}
        >
          <div className="flex items-start sm:items-center gap-2.5 min-w-0">
            <span
              className={`material-symbols-outlined text-[20px] shrink-0 ${
                isBackendConnected ? 'text-severity-high' : 'text-severity-medium'
              }`}
            >
              {isBackendConnected ? 'warning' : 'cloud_off'}
            </span>
            <p className="text-[13px] text-text-primary min-w-0">
              {isBackendConnected
                ? `Connected to the backend, but one request failed (${apiError}). Missing sections show no records instead of sample data.`
                : `Backend disconnected (${apiError ?? 'API URL not configured'}). No live alerts or incidents are shown.`}
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {isAuthError && authSupported && onOpenAuth && (
              <button
                type="button"
                onClick={onOpenAuth}
                className="px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
              >
                Sign in
              </button>
            )}
            <button
              type="button"
              onClick={onDismissBanner}
              className="px-2.5 py-1.5 rounded-lg bg-surface-card hover:bg-surface-hover text-text-secondary hover:text-text-primary text-[12px] transition-colors"
            >
              Dismiss
            </button>
            <button
              type="button"
              onClick={onReconnectApi}
              className="px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
            >
              {isBackendConnected ? 'Retry sync' : 'Check connection'}
            </button>
          </div>
        </div>
      )}

      {/* 6-Card Clickable Security Overview Grid */}
      {isLoading && alerts.length === 0 && incidents.length === 0 && metrics.total_alerts === 0 ? (
        <div
          aria-busy="true"
          aria-label="Loading dashboard metrics"
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3.5"
        >
          {[0, 1, 2, 3, 4, 5].map((idx) => (
            <div
              key={idx}
              className="h-32 rounded-xl bg-surface-card border border-border-subtle/70 p-4 animate-pulse flex flex-col justify-between"
            >
              <div className="h-3 w-20 rounded bg-surface-container-high" />
              <div className="h-8 w-14 rounded bg-surface-container-high" />
              <div className="h-3 w-28 rounded bg-surface-container" />
            </div>
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3.5">
          {/* 1. Total Alerts */}
          <button
            type="button"
            onClick={() => onFilterAlertsBySeverity('all')}
            className="group rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col justify-between gap-2 hover:bg-surface-hover hover:border-primary/40 transition-colors text-left"
          >
            <div className="flex items-center justify-between gap-2 w-full">
              <span className="text-[12px] font-medium text-text-secondary whitespace-nowrap">Total alerts</span>
              <span className="material-symbols-outlined text-[18px] text-secondary shrink-0">
                notifications
              </span>
            </div>
            <div className="text-[28px] leading-[34px] font-bold text-text-primary tabular-nums">
              {metrics.total_alerts.toLocaleString()}
            </div>
            <div className="text-[11px] text-text-muted flex items-center justify-between gap-1 whitespace-nowrap">
              <span>Window: {timeRange}</span>
              <span className="text-primary font-medium shrink-0">View &rarr;</span>
            </div>
          </button>

          {/* 2. Critical Alerts */}
          <button
            type="button"
            onClick={() => onFilterAlertsBySeverity('critical')}
            className="group rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col justify-between gap-2 hover:bg-surface-hover hover:border-severity-critical/50 transition-colors text-left"
          >
            <div className="flex items-center justify-between gap-2 w-full">
              <span className="text-[12px] font-medium text-text-secondary whitespace-nowrap">Critical alerts</span>
              <span className="material-symbols-outlined text-[18px] text-severity-critical shrink-0">
                error
              </span>
            </div>
            <div className="text-[28px] leading-[34px] font-bold text-severity-critical tabular-nums">
              {metrics.critical_alerts.toLocaleString()}
            </div>
            <div className="text-[11px] text-text-muted flex items-center justify-between gap-1 whitespace-nowrap">
              <span>Urgent</span>
              <span className="text-severity-critical font-medium shrink-0">Review &rarr;</span>
            </div>
          </button>

          {/* 3. High Alerts */}
          <button
            type="button"
            onClick={() => onFilterAlertsBySeverity('high')}
            className="group rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col justify-between gap-2 hover:bg-surface-hover hover:border-severity-high/50 transition-colors text-left"
          >
            <div className="flex items-center justify-between gap-2 w-full">
              <span className="text-[12px] font-medium text-text-secondary whitespace-nowrap">High alerts</span>
              <span className="material-symbols-outlined text-[18px] text-severity-high shrink-0">
                warning
              </span>
            </div>
            <div className="text-[28px] leading-[34px] font-bold text-severity-high tabular-nums">
              {metrics.high_alerts.toLocaleString()}
            </div>
            <div className="text-[11px] text-text-muted flex items-center justify-between gap-1 whitespace-nowrap">
              <span>Priority</span>
              <span className="text-severity-high font-medium shrink-0">Filter &rarr;</span>
            </div>
          </button>

          {/* 4. Open Incidents */}
          <button
            type="button"
            onClick={() => onNavigate('incidents')}
            className="group rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col justify-between gap-2 hover:bg-surface-hover hover:border-primary/40 transition-colors text-left"
          >
            <div className="flex items-center justify-between gap-2 w-full">
              <span className="text-[12px] font-medium text-text-secondary whitespace-nowrap">Open incidents</span>
              <span className="material-symbols-outlined text-[18px] text-severity-high shrink-0">
                emergency
              </span>
            </div>
            <div className="text-[28px] leading-[34px] font-bold text-text-primary tabular-nums">
              {metrics.activeIncidents.toLocaleString()}
            </div>
            <div className="text-[11px] text-text-muted flex items-center justify-between gap-1 whitespace-nowrap">
              <span>{metrics.resolvedIncidents} resolved</span>
              <span className="text-primary font-medium shrink-0">Cases &rarr;</span>
            </div>
          </button>

          {/* 5. Investigations in Progress */}
          <button
            type="button"
            onClick={() => onNavigate('ai-investigation')}
            className="group rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col justify-between gap-2 hover:bg-surface-hover hover:border-primary/40 transition-colors text-left"
          >
            <div className="flex items-center justify-between gap-2 w-full">
              <span className="text-[12px] font-medium text-text-secondary whitespace-nowrap">
                Investigations
              </span>
              <span className="material-symbols-outlined text-[18px] text-primary shrink-0">
                psychology
              </span>
            </div>
            <div className="text-[28px] leading-[34px] font-bold text-text-primary tabular-nums">
              {investigationsInProgress.toLocaleString()}
            </div>
            <div className="text-[11px] text-text-muted flex items-center justify-between gap-1 whitespace-nowrap">
              <span>Active</span>
              <span className="text-primary font-medium shrink-0">Open &rarr;</span>
            </div>
          </button>

          {/* 6. Events Received */}
          <button
            type="button"
            onClick={() => onNavigate('log-management')}
            className="group rounded-xl bg-surface-card border border-border-subtle/70 p-4 flex flex-col justify-between gap-2 hover:bg-surface-hover hover:border-primary/40 transition-colors text-left"
          >
            <div className="flex items-center justify-between gap-2 w-full">
              <span className="text-[12px] font-medium text-text-secondary whitespace-nowrap">Events received</span>
              <span className="material-symbols-outlined text-[18px] text-secondary shrink-0">
                receipt_long
              </span>
            </div>
            <div className="text-[28px] leading-[34px] font-bold text-text-primary tabular-nums">
              {metrics.total_events.toLocaleString()}
            </div>
            <div className="text-[11px] text-text-muted flex items-center justify-between gap-1 whitespace-nowrap">
              <span>{metrics.anomaliesScored} scored</span>
              <span className="text-primary font-medium shrink-0">Logs &rarr;</span>
            </div>
          </button>
        </div>
      )}

      {/* Plain-Language Threat Priority Guide + Priority Queue */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary">
              Threat priority guide
            </h2>
            <p className="text-[13px] text-text-secondary">
              Use severity levels to decide what to check first. Click any level to filter alerts.
            </p>
          </div>
          <span className="text-[12px] text-text-muted tabular-nums">
            {metrics.dataOrigin === 'backend' ? 'Live backend counts' : 'No live data connected'}
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
          {sevBreakdown.map((item) => (
            <button
              key={item.severity}
              type="button"
              onClick={() => onFilterAlertsBySeverity(item.severity)}
              className="rounded-lg bg-surface-container-low hover:bg-surface-hover p-3.5 flex flex-col gap-1.5 text-left transition-colors"
            >
              <div className="flex items-center justify-between gap-2">
                <span className={`inline-flex items-center gap-1.5 text-[13px] font-semibold ${item.toneClass}`}>
                  <span className={`w-2 h-2 rounded-full ${item.dotClass}`} />
                  {item.label}
                </span>
                <span className="font-mono text-[14px] font-bold text-text-primary tabular-nums">
                  {item.count.toLocaleString()}
                </span>
              </div>
              <span className="text-[12px] font-medium text-text-primary">{item.actionSummary}</span>
              <span className="text-[12px] text-text-secondary leading-snug">
                {item.plainDescription}
              </span>
            </button>
          ))}
        </div>

        {priorityAlerts.length > 0 && (
          <div className="pt-2 border-t border-border-subtle/60 flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-semibold text-text-primary">
                Highest-priority alerts right now
              </span>
              <button
                type="button"
                onClick={() => onFilterAlertsBySeverity('critical')}
                className="text-[12px] text-primary hover:underline font-medium"
              >
                Review priority alerts &rarr;
              </button>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-2.5">
              {priorityAlerts.map((alert) => {
                const guide = getSeverityGuide(alert.severity);
                return (
                  <button
                    key={alert.event_id}
                    type="button"
                    onClick={() => onInspectAlert(alert.event_id)}
                    className="p-3 rounded-lg bg-surface-container-low hover:bg-surface-hover text-left flex flex-col gap-1 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={`text-[12px] font-semibold ${guide.toneClass}`}>
                        {guide.label} · {guide.actionSummary}
                      </span>
                      <span className="text-[11px] text-text-muted tabular-nums shrink-0">
                        {alert.relativeTime}
                      </span>
                    </div>
                    <span className="text-[13px] font-semibold text-text-primary truncate">
                      {alert.event_type}
                    </span>
                    <span className="text-[12px] text-text-secondary line-clamp-2">
                      Why prioritized: {alert.description}
                    </span>
                    <span className="text-[11px] text-text-muted truncate">
                      Host: {alert.hasHost === false ? 'Not provided' : alert.host}
                      {alert.hasAnomalyScore !== false ? ` · Score ${alert.anomalyScore}/100` : ''}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Main Analytics Grid: Timeline Chart & Severity Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Alert Activity Chart */}
        <div className="lg:col-span-7 rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between mb-3 gap-2">
            <div>
              <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary">
                Alert activity over time
              </h2>
              <p className="text-[12px] text-text-muted">
                Event volume across the last {timeRange} (
                {metrics.dataOrigin === 'backend' ? 'live backend data' : 'no live data'})
              </p>
            </div>
            <span className="font-mono text-[12px] text-text-secondary bg-surface-container-low px-2.5 py-1 rounded tabular-nums">
              {hoveredPoint.label}: <strong className="text-primary">{hoveredPoint.rate}</strong>
            </span>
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
              <p className="text-[14px] font-medium text-text-primary">
                {metrics.dataOrigin === 'backend'
                  ? `No alerts reported in the ${timeRange} window`
                  : `No live alert activity available for ${timeRange}`}
              </p>
              <p className="text-[12px] text-text-secondary max-w-sm">
                {metrics.dataOrigin === 'backend'
                  ? 'Try expanding the time window or refreshing to check for newly ingested events.'
                  : 'Connect the backend API to view real alert volume trends.'}
              </p>
              {timeRange !== '7d' ? (
                <button
                  type="button"
                  onClick={() => onChangeTimeRange('7d')}
                  className="text-[12px] font-medium text-primary hover:underline mt-1"
                >
                  Expand to 7d window
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleRefresh}
                  className="text-[12px] font-medium text-primary hover:underline mt-1"
                >
                  Refresh data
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
                      <stop offset="0%" stopColor="var(--tg-primary)" stopOpacity="0.24" />
                      <stop offset="70%" stopColor="var(--tg-primary)" stopOpacity="0.06" />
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
                    <circle
                      key={pt.label}
                      cx={pt.x}
                      cy={pt.y}
                      r={safeHoveredIdx === idx ? 6 : 4}
                      fill="var(--tg-surface-card)"
                      stroke={pt.isSpike ? 'var(--tg-severity-critical)' : 'var(--tg-primary)'}
                      strokeWidth={safeHoveredIdx === idx ? 3 : 2}
                      className="cursor-pointer transition-all"
                      tabIndex={0}
                      aria-label={`${pt.label}: ${pt.rate}`}
                      onMouseEnter={() => setHoveredPointIdx(idx)}
                      onFocus={() => setHoveredPointIdx(idx)}
                      onClick={() => setHoveredPointIdx(idx)}
                    />
                  ))}
                </svg>
              </div>

              <div className="flex justify-between items-center text-text-muted text-[11px] pt-1 px-1">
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

        {/* Severity Distribution Donut */}
        <div className="lg:col-span-5 rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary">
                Severity breakdown
              </h2>
              <p className="text-[12px] text-text-muted">
                Share of alerts across severity levels ({timeRange})
              </p>
            </div>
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
                <svg className="w-36 h-36 transform -rotate-90" viewBox="0 0 120 120" role="img" aria-label="Severity distribution chart">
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
                          key={seg.severity}
                          cx="60"
                          cy="60"
                          fill="none"
                          r="48"
                          stroke={`var(--tg-severity-${seg.severity})`}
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
                  <span className="text-[11px] text-text-muted">alerts</span>
                </div>
              </div>

              <div className="sm:col-span-7 flex flex-col gap-2 pl-0 sm:pl-2">
                {sevBreakdown.map((row) => (
                  <button
                    key={row.severity}
                    type="button"
                    onClick={() => onFilterAlertsBySeverity(row.severity)}
                    className="flex items-center justify-between p-2 px-3 rounded-lg bg-surface-container-low hover:bg-surface-hover transition-colors text-left"
                  >
                    <div className="flex items-center gap-2">
                      <span className={`w-2.5 h-2.5 rounded-full ${row.dotClass}`} />
                      <span className="text-[13px] text-text-primary">{row.label}</span>
                    </div>
                    <div className="flex items-center gap-2 tabular-nums">
                      <span className="font-mono text-[12px] text-text-primary font-bold">
                        {row.count.toLocaleString()}
                      </span>
                      <span className="font-mono text-[12px] text-text-muted">{row.pct}</span>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="pt-3 flex items-center justify-between text-text-muted text-[12px]">
            <span>Updated {metrics.lastUpdated}</span>
            <span className="text-text-secondary">
              {metrics.dataOrigin === 'backend' ? 'Backend aggregated' : 'No live data'}
            </span>
          </div>
        </div>
      </div>

      {/* Operational Panels: Incidents & Recent Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6 rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3 gap-2">
            <div>
              <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary">
                Active incidents
              </h2>
              <p className="text-[12px] text-text-muted tabular-nums">
                {openIncidents.length} open · {metrics.resolvedIncidents} resolved
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('incidents')}
              className="inline-flex items-center gap-1 text-[12px] font-medium text-primary hover:underline"
            >
              <span>View all</span>
              <span className="material-symbols-outlined text-[16px]">arrow_forward</span>
            </button>
          </div>

          <div className="flex flex-col gap-2">
            {isLoading ? (
              [0, 1, 2].map((i) => (
                <div key={i} className="h-16 rounded-lg bg-surface-container-low animate-pulse" />
              ))
            ) : incidents.length === 0 ? (
              <div className="p-6 rounded-lg bg-surface-container-low text-center text-[13px] text-text-muted">
                No incident cases are currently loaded.
              </div>
            ) : (
              incidents.slice(0, 3).map((inc) => {
                const guide = getSeverityGuide(inc.severity);
                return (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => onSelectIncident(inc.id)}
                    className="p-3 rounded-lg bg-surface-container-low hover:bg-surface-hover flex flex-col gap-1 transition-colors text-left"
                  >
                    <div className="flex items-center justify-between gap-2 w-full">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className={`font-mono text-[12px] font-semibold shrink-0 ${guide.toneClass}`}>
                          {inc.id}
                        </span>
                        <span className="text-[13px] text-text-primary font-medium truncate">
                          {inc.shortTitle}
                        </span>
                      </div>
                      <span className={`text-[12px] font-medium shrink-0 ${guide.toneClass}`}>
                        {guide.label}
                      </span>
                    </div>
                    <div className="flex items-center justify-between text-text-muted text-[12px] w-full">
                      <span className="truncate">
                        Host: {inc.primaryHost} · {inc.statusLabel}
                      </span>
                      <span className="shrink-0 tabular-nums">{inc.timeLabel}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>

          <div className="pt-3 flex items-center justify-between text-text-muted text-[12px]">
            <span>Mean time to triage: {metrics.meanTimeToTriage}</span>
            <span>
              {(incidentsOrigin ?? incidents[0]?.dataOrigin ?? 'none') === 'backend'
                ? 'Synced with backend'
                : 'No live incident data'}
            </span>
          </div>
        </div>

        <div className="lg:col-span-6 rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3 gap-2">
            <div>
              <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary">
                Recent security activity
              </h2>
              <p className="text-[12px] text-text-muted">
                Latest events detected in the {timeRange} window
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('threat-detection')}
              className="inline-flex items-center gap-1 text-[12px] font-medium text-primary hover:underline"
            >
              <span>All alerts</span>
              <span className="material-symbols-outlined text-[16px]">arrow_forward</span>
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
                <p className="text-[12px] text-text-secondary max-w-md break-words">
                  {alertsError}
                </p>
                <button
                  type="button"
                  onClick={onRetryAlerts ?? onRefreshTelemetry}
                  className="mt-1 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
                >
                  <span className="material-symbols-outlined text-[15px]">refresh</span>
                  <span>Retry activity</span>
                </button>
              </div>
            ) : scopedAlerts.length === 0 ? (
              <div className="p-6 rounded-lg bg-surface-container-low text-center flex flex-col items-center gap-2 text-[13px] text-text-muted">
                <span>
                  {effectiveAlertsOrigin === 'backend'
                    ? alerts.length > 0
                      ? `No activity records inside the ${timeRange} window.`
                      : 'No recent alerts were returned by the backend.'
                    : `No live events available in ${timeRange}.`}
                </span>
                <div className="flex items-center gap-3">
                  {timeRange !== '7d' && alerts.length > 0 && (
                    <button
                      type="button"
                      onClick={() => onChangeTimeRange('7d')}
                      className="text-[12px] font-medium text-primary hover:underline"
                    >
                      Expand to 7d window
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={onRetryAlerts ?? onRefreshTelemetry}
                    className="text-[12px] font-medium text-primary hover:underline"
                  >
                    Refresh
                  </button>
                </div>
              </div>
            ) : (
              scopedAlerts.slice(0, 3).map((ev) => {
                const guide = getSeverityGuide(ev.severity);
                const displayStatus =
                  ev.status === 'proposal_staged'
                    ? 'Action staged'
                    : ev.status === 'false_positive'
                      ? 'Suppressed'
                      : (ev.apiStatus ?? ev.status);
                return (
                  <button
                    key={ev.event_id}
                    type="button"
                    onClick={() => onInspectAlert(ev.event_id)}
                    className="p-3 rounded-lg bg-surface-container-low hover:bg-surface-hover flex items-start justify-between gap-2 transition-colors text-left"
                  >
                    <div className="flex items-start gap-2.5 min-w-0">
                      <span
                        className={`material-symbols-outlined text-[18px] mt-0.5 shrink-0 ${guide.toneClass}`}
                      >
                        {ev.severity === 'critical'
                          ? 'error'
                          : ev.severity === 'high'
                            ? 'warning'
                            : 'info'}
                      </span>
                      <div className="flex flex-col min-w-0 gap-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[13px] text-text-primary font-medium truncate">
                            {ev.event_type}
                          </span>
                          <span className={`text-[12px] font-medium shrink-0 ${guide.toneClass}`}>
                            {guide.label}
                          </span>
                          {ev.isSimulated && (
                            <span className="text-[11px] font-medium text-secondary shrink-0">
                              Simulated
                            </span>
                          )}
                        </div>
                        <p className="text-[12px] text-text-secondary line-clamp-1">
                          {ev.description}
                        </p>
                        <span className="text-[11px] text-text-muted truncate">
                          {ev.hasHost === false ? 'Host not provided' : ev.host} · {displayStatus}
                        </span>
                      </div>
                    </div>
                    <div className="flex flex-col items-end shrink-0 pl-2 text-[11px] tabular-nums">
                      <span className="text-text-secondary">{ev.relativeTime}</span>
                      <span className="text-text-muted">{ev.timestamp}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>

          <div className="pt-3 flex items-center justify-between text-text-muted text-[12px]">
            <span>
              Showing {Math.min(3, scopedAlerts.length)} of {scopedAlerts.length}
            </span>
            <span>
              {effectiveAlertsOrigin === 'backend'
                ? systemStatus.latencyMs !== null
                  ? `API latency ${systemStatus.latencyMs}ms`
                  : 'Connected to /api/alerts'
                : 'No live stream'}
            </span>
          </div>
        </div>
      </div>

      {/* Security Pipeline Status */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-[16px] leading-[24px] font-semibold text-text-primary">
              Security pipeline
            </h2>
            <p className="text-[12px] text-text-muted">
              Click any stage to see how events move from collection to response.
            </p>
          </div>
          <span
            className={`inline-flex items-center gap-1.5 text-[12px] font-medium ${
              isBackendConnected ? 'text-status-operational' : 'text-severity-medium'
            }`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                isBackendConnected ? 'bg-status-operational' : 'bg-severity-medium'
              }`}
            />
            {isBackendConnected ? 'Backend connected' : 'Backend disconnected'}
          </span>
        </div>

        <div className="relative py-2 overflow-x-auto">
          <div className="min-w-[680px] flex items-start justify-between relative gap-2">
            <div className="absolute top-6 left-10 right-10 h-px bg-border-subtle z-0" />
            {pipelineStages.map((stage) => {
              const selected = selectedStageId === stage.id;
              return (
                <button
                  key={stage.id}
                  type="button"
                  onClick={() => setSelectedStageId(stage.id)}
                  className={`relative z-10 flex-1 flex flex-col items-center gap-1.5 px-2 py-1.5 rounded-lg transition-colors ${
                    selected ? 'bg-surface-hover/80' : 'hover:bg-surface-container-low/60'
                  }`}
                >
                  <div
                    className={`w-10 h-10 rounded-full flex items-center justify-center transition-colors ${
                      stage.colorClass
                    } ${selected ? 'ring-2 ring-primary/40' : ''}`}
                  >
                    <span className="material-symbols-outlined text-[18px]">{stage.icon}</span>
                  </div>
                  <span className="text-[12px] text-text-primary font-medium text-center leading-tight">
                    {stage.label}
                  </span>
                  <span className={`text-[11px] font-medium ${stage.statusClass}`}>
                    {stage.status}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="px-3.5 py-2.5 rounded-lg bg-surface-container-low flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[13px]">
          <div className="text-text-secondary">
            <strong className="text-text-primary mr-1.5">{activeStage.label}:</strong>
            <span>{activeStage.detail}</span>
          </div>
          <button
            type="button"
            onClick={() =>
              onNavigate(activeStage.id === 'investigate' ? 'ai-investigation' : 'performance')
            }
            className="text-[12px] font-medium text-primary hover:underline shrink-0 text-left"
          >
            View details &rarr;
          </button>
        </div>
      </div>

      {/* Compact System Health */}
      {capabilities.length > 0 && (
        <CapabilityStatusPanel
          capabilities={capabilities}
          compact
          isLoading={isLoading}
          onRefresh={onRefreshTelemetry}
          lastSynced={lastSuccessfulSync ? systemStatus.lastChecked : null}
        />
      )}
    </div>
  );
};
