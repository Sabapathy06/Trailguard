import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertEvent,
  AlertTab,
  DataOrigin,
  Severity,
  SystemStatus,
  TimeRangeFilter,
} from '../types/soc';
import {
  AlertSortField,
  buildAlertsCsvContent,
  filterAlerts,
  filterAlertsByTimeRange,
  SortDirection,
  sortAlerts,
} from '../utils/socAnalytics';

interface AlertsViewProps {
  alerts: AlertEvent[];
  systemStatus: SystemStatus;
  dataOrigin: DataOrigin;
  totalCount?: number | null;
  isLoading: boolean;
  apiError: string | null;
  initialSeverityFilter: Severity | 'all';
  initialSearchQuery?: string;
  autoRefresh: boolean;
  onToggleAutoRefresh: () => void;
  onInspectAlert: (alertId: string) => void;
  onQuickAction: (alertId: string, action: 'isolate' | 'revoke' | 'false_positive') => void;
  onRetry?: () => void;
  onLoadMoreAlerts?: () => void;
  loadingMoreAlerts?: boolean;
  authSupported?: boolean;
  canMutateBackend?: boolean;
  onOpenAuth?: () => void;
  onToast: (message: string, tone?: 'primary' | 'warning' | 'critical' | 'info') => void;
}

export const AlertsView: React.FC<AlertsViewProps> = ({
  alerts,
  systemStatus,
  dataOrigin,
  totalCount = null,
  isLoading,
  apiError,
  initialSeverityFilter,
  initialSearchQuery = '',
  autoRefresh,
  onToggleAutoRefresh,
  onInspectAlert,
  onQuickAction,
  onRetry,
  onLoadMoreAlerts,
  loadingMoreAlerts = false,
  authSupported = false,
  canMutateBackend = false,
  onOpenAuth,
  onToast,
}) => {
  const [activeTab, setActiveTab] = useState<AlertTab>('all');
  const [searchQuery, setSearchQuery] = useState(initialSearchQuery);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>(initialSeverityFilter);
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [hostFilter, setHostFilter] = useState<string>('all');
  const [timeRange, setTimeRange] = useState<TimeRangeFilter>('7d');
  const [sortField, setSortField] = useState<AlertSortField>('severity');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [pageSize, setPageSize] = useState<number>(10);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [exporting, setExporting] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setSeverityFilter(initialSeverityFilter);
  }, [initialSeverityFilter]);

  useEffect(() => {
    if (initialSearchQuery !== undefined) {
      setSearchQuery(initialSearchQuery);
      setCurrentPage(1);
    }
  }, [initialSearchQuery]);

  const timeScopedAlerts = useMemo(
    () => filterAlertsByTimeRange(alerts, timeRange),
    [alerts, timeRange]
  );

  const filteredAlerts = useMemo(() => {
    const filtered = filterAlerts(timeScopedAlerts, {
      tab: activeTab,
      severity: severityFilter,
      source: sourceFilter,
      host: hostFilter,
      query: searchQuery,
    });
    return sortAlerts(filtered, sortField, sortDirection);
  }, [
    timeScopedAlerts,
    activeTab,
    severityFilter,
    sourceFilter,
    hostFilter,
    searchQuery,
    sortField,
    sortDirection,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredAlerts.length / pageSize));
  const safePage = Math.min(currentPage, totalPages);
  const pagedAlerts = filteredAlerts.slice((safePage - 1) * pageSize, safePage * pageSize);

  const toggleSort = (field: AlertSortField) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDirection(field === 'host' || field === 'id' ? 'asc' : 'desc');
    }
    setCurrentPage(1);
  };

  const renderSortIcon = (field: AlertSortField) => {
    if (sortField !== field) {
      return (
        <span className="material-symbols-outlined text-[14px] opacity-40">unfold_more</span>
      );
    }
    return (
      <span className="material-symbols-outlined text-[14px] text-primary">
        {sortDirection === 'asc' ? 'arrow_upward' : 'arrow_downward'}
      </span>
    );
  };

  const handleResetFilters = () => {
    setSearchQuery('');
    setSeverityFilter('all');
    setSourceFilter('all');
    setHostFilter('all');
    setTimeRange('7d');
    setActiveTab('all');
    setCurrentPage(1);
  };

  const handleExportCsv = () => {
    setExporting(true);
    const csvContent = buildAlertsCsvContent(filteredAlerts);
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `trailguard-alerts-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);

    setTimeout(() => {
      setExporting(false);
      onToast(`Exported ${filteredAlerts.length} detection records to CSV.`, 'primary');
    }, 350);
  };

  const criticalCount = alerts.filter((a) => a.severity === 'critical').length;
  const highCount = alerts.filter((a) => a.severity === 'high').length;
  const reviewCount = alerts.filter((a) => a.tabCategory === 'review').length;
  const suppressedCount = alerts.filter(
    (a) => a.tabCategory === 'suppressed' || a.status === 'false_positive'
  ).length;
  const anomaliesScoredCount = alerts.filter(
    (a) => a.hasAnomalyScore !== false && a.anomalyScore >= 70
  ).length;
  const suppressedRatePct =
    alerts.length > 0 ? ((suppressedCount / alerts.length) * 100).toFixed(1) : '0.0';

  const sourceOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of alerts) {
      if (a.hasSourceTool === false) continue;
      if (!map.has(a.sourceKey)) {
        map.set(a.sourceKey, a.source_tool);
      }
    }
    return Array.from(map.entries());
  }, [alerts]);

  const hostOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of alerts) {
      if (a.hasHost === false) continue;
      if (!map.has(a.hostKey)) {
        map.set(a.hostKey, a.host);
      }
    }
    return Array.from(map.entries());
  }, [alerts]);

  const isBackendConnected = systemStatus.connectionState === 'connected';

  return (
    <div className="flex flex-col w-full px-6 pb-8 max-w-[1720px] mx-auto">
      {/* Eyebrow & Connection Status */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pt-5 pb-2">
        <div className="flex flex-col">
          <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-text-muted tracking-widest uppercase">
            <span className="w-1.5 h-1.5 rounded-full bg-primary inline-block" />
            <span>SECURITY OPERATIONS CENTER</span>
            <span className="text-text-muted">/</span>
            <span className="text-primary font-semibold">SECURITY ALERTS</span>
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary mt-1">
            Security Alerts & Detection Stream
          </h1>
          <p className="text-[12px] text-text-secondary mt-0.5">
            Normalized SecurityEvent telemetry with severity classification, source tool attribution, sorting, and triage staging.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 px-3 py-1.5 bg-surface-container rounded-full shadow-sm">
            <span className="relative flex h-2 w-2">
              {isBackendConnected && (
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-status-operational opacity-75" />
              )}
              <span
                className={`relative inline-flex rounded-full h-2 w-2 ${
                  isBackendConnected ? 'bg-status-operational' : 'bg-severity-medium'
                }`}
              />
            </span>
            <span className="font-mono text-[11px] text-text-secondary">FastAPI API:</span>
            <span
              className={`font-mono text-[11px] font-semibold uppercase ${
                isBackendConnected ? 'text-status-operational' : 'text-severity-medium'
              }`}
            >
              {isBackendConnected ? 'connected' : 'disconnected'}
            </span>
            <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-card text-severity-medium uppercase">
              {dataOrigin === 'backend' ? 'Backend' : 'No Data'}
            </span>
          </div>

          <button
            type="button"
            onClick={handleExportCsv}
            className="flex items-center gap-1.5 px-3 py-2 bg-surface-card border border-border-subtle text-text-primary rounded-lg text-[12px] hover:bg-surface-hover transition-all shadow-sm whitespace-nowrap"
          >
            <span className="material-symbols-outlined text-[18px] text-text-secondary">
              {exporting ? 'downloading' : 'download'}
            </span>
            <span>{exporting ? 'Exporting...' : 'Export CSV'}</span>
          </button>
        </div>
      </div>

      {/* Data Provenance / Error */}
      <div
        role={apiError ? 'alert' : undefined}
        className={`mt-2 p-3 rounded-lg flex items-center justify-between gap-3 shadow-sm border ${
          apiError
            ? 'bg-severity-high/10 border-severity-high/30'
            : 'bg-surface-card border-border-subtle/70'
        }`}
      >
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-surface-container flex items-center justify-center shrink-0">
            <span
              className={`material-symbols-outlined text-[20px] ${
                apiError ? 'text-severity-high' : 'text-secondary'
              }`}
            >
              {apiError ? 'error_outline' : 'info'}
            </span>
          </div>
          <div className="flex flex-col min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className={`font-mono text-[11px] uppercase font-semibold ${
                  apiError ? 'text-severity-high' : 'text-secondary'
                }`}
              >
                {apiError
                  ? dataOrigin === 'backend'
                    ? 'Backend Alerts Request Failed'
                        : 'Backend Alerts Unavailable'
                  : dataOrigin === 'backend'
                    ? 'Live FastAPI Alert Stream (/api/alerts)'
                        : 'No Live Alert Data'}
              </span>
              <span className="font-mono text-[11px] text-text-muted">·</span>
              <span className="font-mono text-[11px] text-text-muted">
                {apiError
                  ? apiError
                  : dataOrigin === 'backend'
                    ? 'Fields omitted by /api/alerts (host, source_tool, raw_reference) are marked Unavailable'
                    : 'No backend alerts are being displayed'}
              </span>
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {apiError &&
            /sign in|401|auth_required/i.test(apiError) &&
            authSupported &&
            onOpenAuth && (
              <button
                type="button"
                onClick={onOpenAuth}
                className="flex items-center gap-1 px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
              >
                <span className="material-symbols-outlined text-[14px]">login</span>
                <span>Sign In</span>
              </button>
            )}
          {onRetry && (apiError || dataOrigin !== 'backend') && (
            <button
              type="button"
              onClick={onRetry}
              disabled={isLoading}
              className="flex items-center gap-1 px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors disabled:opacity-60"
            >
              <span className={`material-symbols-outlined text-[14px] ${isLoading ? 'animate-spin' : ''}`}>
                refresh
              </span>
              <span>{isLoading ? 'Retrying...' : 'Retry'}</span>
            </button>
          )}
          <button
            type="button"
            onClick={onToggleAutoRefresh}
            className="hidden sm:flex items-center gap-1.5 font-mono text-[11px] text-text-muted hover:text-text-primary px-2 py-1 rounded bg-surface-container-low shrink-0"
          >
            <span>Polling:</span>
            <span className={`font-semibold ${autoRefresh ? 'text-primary' : 'text-text-muted'}`}>
              {autoRefresh ? 'ACTIVE (10s)' : 'PAUSED'}
            </span>
          </button>
        </div>
      </div>

      {/* KPI Metric Cluster (Calculated from live alerts state) */}
      {(() => {
        const kpiUnavailable = isLoading || (Boolean(apiError) && alerts.length === 0);
        return (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mt-3">
            <div className="bg-surface-card border border-border-subtle/70 p-3.5 rounded-lg flex flex-col justify-between shadow-sm">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] text-text-secondary uppercase">
                  Total Alerts Loaded
                </span>
                <div className="w-7 h-7 rounded bg-surface-container flex items-center justify-center">
                  <span className="material-symbols-outlined text-secondary text-[16px]">
                    dynamic_feed
                  </span>
                </div>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-[20px] font-bold text-text-primary tracking-tight tabular-nums">
                  {kpiUnavailable ? '—' : alerts.length.toLocaleString()}
                </span>
                <span className="font-mono text-[11px] text-severity-medium">
                  ({dataOrigin === 'backend' ? 'backend' : 'demo sample'})
                </span>
              </div>
              <div className="mt-1 text-[12px] text-text-muted">
                {kpiUnavailable
                  ? 'Alerts unavailable during load/error'
                  : totalCount !== null && dataOrigin === 'backend' && totalCount > alerts.length
                    ? `${timeScopedAlerts.length} visible · ${totalCount.toLocaleString()} total in API`
                    : `${timeScopedAlerts.length} visible in ${timeRange} window`}
              </div>
            </div>

            <div className="bg-surface-card border border-border-subtle/70 p-3.5 rounded-lg flex flex-col justify-between shadow-sm">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] text-text-secondary uppercase">
                  Critical & High Alerts
                </span>
                <div className="w-7 h-7 rounded bg-surface-container flex items-center justify-center">
                  <span className="material-symbols-outlined text-severity-critical text-[16px]">
                    crisis_alert
                  </span>
                </div>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-[20px] font-bold text-severity-critical tracking-tight tabular-nums">
                  {kpiUnavailable ? '—' : criticalCount + highCount}
                </span>
                <span className="font-mono text-[11px] text-text-muted">priority</span>
              </div>
              <div className="mt-1 flex items-center gap-1 font-mono text-[11px] text-severity-high flex-wrap">
                <span className="whitespace-nowrap">
                  {kpiUnavailable ? '—' : criticalCount} Critical
                </span>
                <span className="text-text-muted whitespace-nowrap">
                  · {kpiUnavailable ? '—' : highCount} High
                </span>
              </div>
            </div>

            <div className="bg-surface-card border border-border-subtle/70 p-3.5 rounded-lg flex flex-col justify-between shadow-sm">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] text-text-secondary uppercase">
                  Anomalies Scored (&ge;70)
                </span>
                <div className="w-7 h-7 rounded bg-surface-container flex items-center justify-center">
                  <span className="material-symbols-outlined text-secondary text-[16px]">
                    psychology
                  </span>
                </div>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-[20px] font-bold text-text-primary tracking-tight tabular-nums">
                  {kpiUnavailable ? '—' : anomaliesScoredCount}
                </span>
                <span className="font-mono text-[11px] text-text-muted">divergent</span>
              </div>
              <div className="mt-1 text-[12px] text-text-muted">
                Deviation metric · requires analyst triage
              </div>
            </div>

            <div className="bg-surface-card border border-border-subtle/70 p-3.5 rounded-lg flex flex-col justify-between shadow-sm">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] text-text-secondary uppercase">
                  Suppressed / Nominal
                </span>
                <div className="w-7 h-7 rounded bg-surface-container flex items-center justify-center">
                  <span className="material-symbols-outlined text-status-operational text-[16px]">
                    filter_alt_off
                  </span>
                </div>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-[20px] font-bold text-status-operational tracking-tight tabular-nums">
                  {kpiUnavailable ? '—' : `${suppressedRatePct}%`}
                </span>
                <span className="font-mono text-[11px] text-text-muted">
                  ({kpiUnavailable ? '—' : suppressedCount} events)
                </span>
              </div>
              <div className="mt-1 text-[12px] text-text-muted">
                False positives & verified routine noise
              </div>
            </div>
          </div>
        );
      })()}

      {/* State Tabs / Filter Strip */}
      <div className="mt-5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex items-center gap-1 overflow-x-auto pb-1 lg:pb-0">
          {[
            { id: 'all' as AlertTab, label: 'All Events', count: `${alerts.length}` },
            { id: 'review' as AlertTab, label: 'Requires Review', count: `${reviewCount}` },
            { id: 'suppressed' as AlertTab, label: 'Suppressed / Noise', count: `${suppressedCount}` },
          ].map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setActiveTab(tab.id);
                  setCurrentPage(1);
                }}
                className={`px-3 py-2 rounded-lg text-[12px] transition-all flex items-center gap-1.5 whitespace-nowrap ${
                  active
                    ? 'font-semibold bg-surface-hover text-primary shadow-sm'
                    : 'text-text-secondary hover:text-text-primary hover:bg-surface-card'
                }`}
              >
                <span>{tab.label}</span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-bold leading-none ${
                    active
                      ? 'bg-primary text-on-primary'
                      : tab.id === 'review'
                        ? 'bg-surface-container text-severity-high'
                        : 'bg-surface-container text-text-muted'
                  }`}
                >
                  {tab.count}
                </span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] text-text-muted">
          <span>Sorted by:</span>
          <span className="text-primary font-semibold uppercase">
            {sortField} ({sortDirection})
          </span>
        </div>
      </div>

      {/* Search & Modular Filters Toolbar */}
      <div className="mt-2 p-3 bg-surface-card border border-border-subtle/70 rounded-lg flex flex-col md:flex-row gap-2 items-stretch md:items-center justify-between shadow-sm">
        <div className="relative flex-1 min-w-[240px]">
          <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-text-muted text-[18px]">
            search
          </span>
          <input
            ref={searchInputRef}
            type="text"
            aria-label="Filter alerts by event_id, host, source_tool, description, or raw_reference"
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value);
              setCurrentPage(1);
            }}
            placeholder="Filter by event_id, host, source_tool, raw_reference, CVE..."
            className="w-full pl-9 pr-4 py-2 bg-surface-container-low text-text-primary placeholder:text-text-muted text-[12px] rounded-lg focus:outline-none focus:bg-surface-hover transition-all"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative">
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value as Severity | 'all');
                setCurrentPage(1);
              }}
              className="appearance-none pl-3 pr-8 py-2 bg-surface-container-low text-text-secondary hover:text-text-primary rounded-lg text-[12px] focus:outline-none cursor-pointer"
            >
              <option value="all">Severity: All</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <span className="material-symbols-outlined pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-text-muted text-[16px]">
              expand_more
            </span>
          </div>

          <div className="relative">
            <select
              aria-label="Filter by source tool"
              value={sourceFilter}
              onChange={(e) => {
                setSourceFilter(e.target.value);
                setCurrentPage(1);
              }}
              className="appearance-none pl-3 pr-8 py-2 bg-surface-container-low text-text-secondary hover:text-text-primary rounded-lg text-[12px] focus:outline-none cursor-pointer"
            >
              <option value="all">Source: All Tools</option>
              {sourceOptions.map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </select>
            <span className="material-symbols-outlined pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-text-muted text-[16px]">
              expand_more
            </span>
          </div>

          <div className="relative">
            <select
              aria-label="Filter by host"
              value={hostFilter}
              onChange={(e) => {
                setHostFilter(e.target.value);
                setCurrentPage(1);
              }}
              className="appearance-none pl-3 pr-8 py-2 bg-surface-container-low text-text-secondary hover:text-text-primary rounded-lg text-[12px] focus:outline-none cursor-pointer"
            >
              <option value="all">Host: All Hosts</option>
              {hostOptions.map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </select>
            <span className="material-symbols-outlined pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-text-muted text-[16px]">
              expand_more
            </span>
          </div>

          <div className="relative">
            <select
              aria-label="Filter by time window"
              value={timeRange}
              onChange={(e) => {
                setTimeRange(e.target.value as TimeRangeFilter);
                setCurrentPage(1);
              }}
              className="appearance-none pl-3 pr-8 py-2 bg-surface-container-low text-text-secondary hover:text-text-primary rounded-lg text-[12px] focus:outline-none cursor-pointer"
            >
              <option value="7d">Last 7 Days</option>
              <option value="24h">Last 24 Hours</option>
              <option value="1h">Last 1 Hour</option>
            </select>
            <span className="material-symbols-outlined pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-text-muted text-[16px]">
              schedule
            </span>
          </div>

          <button
            type="button"
            onClick={handleResetFilters}
            aria-label="Reset filters"
            title="Reset Filters"
            className="p-2 bg-surface-container-low text-text-muted hover:text-text-primary rounded-lg transition-colors"
          >
            <span className="material-symbols-outlined text-[18px]">replay</span>
          </button>
        </div>
      </div>

      {/* Primary Interactive Security Alerts Data Table */}
      <div className="mt-3 bg-surface-card border border-border-subtle/70 rounded-lg overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[12px]">
            <thead>
              <tr className="bg-surface-container-low font-mono text-[10px] text-text-muted uppercase select-none">
                <th className="py-3 px-1.5 w-8 text-center">#</th>
                <th
                  className="py-3 px-2"
                  aria-sort={
                    sortField === 'severity'
                      ? sortDirection === 'asc'
                        ? 'ascending'
                        : 'descending'
                      : 'none'
                  }
                >
                  <button
                    type="button"
                    onClick={() => toggleSort('severity')}
                    className="inline-flex items-center gap-1 hover:text-text-primary uppercase font-semibold whitespace-nowrap"
                  >
                    <span>Severity</span>
                    {renderSortIcon('severity')}
                  </button>
                </th>
                <th
                  className="py-3 px-2"
                  aria-sort={
                    sortField === 'id'
                      ? sortDirection === 'asc'
                        ? 'ascending'
                        : 'descending'
                      : 'none'
                  }
                >
                  <button
                    type="button"
                    onClick={() => toggleSort('id')}
                    className="inline-flex items-center gap-1 hover:text-text-primary uppercase font-semibold whitespace-nowrap"
                  >
                    <span>Event ID</span>
                    {renderSortIcon('id')}
                  </button>
                </th>
                <th
                  className="py-3 px-2"
                  aria-sort={
                    sortField === 'timestamp'
                      ? sortDirection === 'asc'
                        ? 'ascending'
                        : 'descending'
                      : 'none'
                  }
                >
                  <button
                    type="button"
                    onClick={() => toggleSort('timestamp')}
                    className="inline-flex items-center gap-1 hover:text-text-primary uppercase font-semibold whitespace-nowrap"
                  >
                    <span>Timestamp</span>
                    {renderSortIcon('timestamp')}
                  </button>
                </th>
                <th className="py-3 px-2">Event Type & Description</th>
                <th
                  className="py-3 px-2"
                  aria-sort={
                    sortField === 'host'
                      ? sortDirection === 'asc'
                        ? 'ascending'
                        : 'descending'
                      : 'none'
                  }
                >
                  <button
                    type="button"
                    onClick={() => toggleSort('host')}
                    className="inline-flex items-center gap-1 hover:text-text-primary uppercase font-semibold whitespace-nowrap"
                  >
                    <span>Host / Source</span>
                    {renderSortIcon('host')}
                  </button>
                </th>
                <th
                  className="py-3 px-2"
                  aria-sort={
                    sortField === 'anomalyScore'
                      ? sortDirection === 'asc'
                        ? 'ascending'
                        : 'descending'
                      : 'none'
                  }
                >
                  <button
                    type="button"
                    onClick={() => toggleSort('anomalyScore')}
                    className="inline-flex items-center gap-1 hover:text-text-primary uppercase font-semibold whitespace-nowrap"
                  >
                    <span>Score</span>
                    {renderSortIcon('anomalyScore')}
                  </button>
                </th>
                <th className="py-3 px-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody
              aria-busy={isLoading ? 'true' : undefined}
              className="divide-y divide-border-subtle/40"
            >
              {isLoading ? (
                [0, 1, 2, 3].map((idx) => (
                  <tr key={idx} className="animate-pulse">
                    <td colSpan={8} className="py-4 px-4">
                      <div className="h-5 rounded bg-surface-container-low w-full" />
                    </td>
                  </tr>
                ))
              ) : apiError && alerts.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 px-6 text-center">
                    <div role="alert" className="flex flex-col items-center gap-2">
                      <span className="material-symbols-outlined text-[32px] text-severity-high">
                        {/sign in|401|auth_required/i.test(apiError) ? 'lock' : 'error_outline'}
                      </span>
                      <p className="text-[14px] font-semibold text-text-primary">
                        {/sign in|401|auth_required/i.test(apiError)
                          ? 'Sign in required to load live security alerts'
                          : 'Unable to load security alerts from backend'}
                      </p>
                      <p className="font-mono text-[12px] text-text-secondary max-w-md break-words">
                        {apiError}
                      </p>
                      <div className="flex items-center gap-2 mt-2">
                        {/sign in|401|auth_required/i.test(apiError) &&
                          authSupported &&
                          onOpenAuth && (
                            <button
                              type="button"
                              onClick={onOpenAuth}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
                            >
                              <span className="material-symbols-outlined text-[14px]">login</span>
                              <span>Sign In</span>
                            </button>
                          )}
                        {onRetry && (
                          <button
                            type="button"
                            onClick={onRetry}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover font-mono text-[11px] font-semibold transition-colors"
                          >
                            <span className="material-symbols-outlined text-[14px]">refresh</span>
                            <span>Retry Alerts</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </td>
                </tr>
              ) : alerts.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 px-6 text-center">
                    <div className="flex flex-col items-center gap-2">
                      <span className="material-symbols-outlined text-[32px] text-text-muted">
                        verified_user
                      </span>
                      <p className="text-[14px] font-medium text-text-primary">
                        {dataOrigin === 'backend'
                          ? 'No security alerts reported by the backend'
                          : 'No security alerts available'}
                      </p>
                      <p className="text-[12px] text-text-muted max-w-md">
                        {dataOrigin === 'backend'
                          ? 'FastAPI /api/alerts returned an empty list (0 stored alerts). Ingest real telemetry or refresh.'
                          : 'No alert records are currently available.'}
                      </p>
                      <div className="flex items-center gap-2 mt-1">
                        {onRetry && (
                          <button
                            type="button"
                            onClick={onRetry}
                            className="px-3 py-1.5 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover font-mono text-[11px] font-semibold"
                          >
                            Refresh Alerts
                          </button>
                        )}
                      </div>
                    </div>
                  </td>
                </tr>
              ) : pagedAlerts.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 px-6 text-center">
                    <div className="flex flex-col items-center gap-2">
                      <span className="material-symbols-outlined text-[32px] text-text-muted">
                        search_off
                      </span>
                      <p className="text-[14px] font-medium text-text-primary">
                        No telemetry events match current filters
                      </p>
                      <button
                        type="button"
                        onClick={handleResetFilters}
                        className="mt-1 px-3 py-1.5 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold"
                      >
                        Reset Filters
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                pagedAlerts.map((row) => {
                  const isExpanded = expandedId === row.event_id;
                  const sevStyles = {
                    critical: {
                      badge: 'bg-severity-critical/10 text-severity-critical',
                      icon: 'error',
                      dot: 'bg-severity-critical',
                      scoreText: 'text-severity-critical',
                    },
                    high: {
                      badge: 'bg-severity-high/10 text-severity-high',
                      icon: 'warning',
                      dot: 'bg-severity-high',
                      scoreText: 'text-severity-high',
                    },
                    medium: {
                      badge: 'bg-severity-medium/10 text-severity-medium',
                      icon: 'report',
                      dot: 'bg-severity-medium',
                      scoreText: 'text-severity-medium',
                    },
                    low: {
                      badge: 'bg-severity-low/10 text-severity-low',
                      icon: 'check_circle',
                      dot: 'bg-severity-low',
                      scoreText: 'text-severity-low',
                    },
                  }[row.severity];

                  return (
                    <React.Fragment key={row.event_id}>
                      <tr
                        onClick={() => setExpandedId(isExpanded ? null : row.event_id)}
                        className={`transition-colors group cursor-pointer ${
                          isExpanded
                            ? 'bg-surface-container-low'
                            : 'bg-surface-card hover:bg-surface-hover/80'
                        }`}
                      >
                        <td className="py-3 px-1.5 text-center">
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            aria-label={`Toggle details for ${row.event_id}`}
                            className="text-text-muted group-hover:text-primary transition-transform"
                          >
                            <span className="material-symbols-outlined text-[18px]">
                              {isExpanded ? 'expand_more' : 'chevron_right'}
                            </span>
                          </button>
                        </td>
                        <td className="py-3 px-2">
                          <div
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-mono text-[10px] font-semibold uppercase ${sevStyles.badge}`}
                          >
                            <span className="material-symbols-outlined text-[13px]">
                              {sevStyles.icon}
                            </span>
                            <span>{row.severity}</span>
                          </div>
                        </td>
                        <td className="py-3 px-2 font-mono text-[11px] text-primary font-medium tracking-tight whitespace-nowrap max-w-[160px]">
                          <div className="truncate" title={row.alert_id ?? row.event_id}>
                            {row.alert_id ?? row.event_id}
                          </div>
                          <div
                            className="text-[10px] text-text-muted truncate"
                            title={row.alert_id ? row.event_id : row.raw_reference}
                          >
                            {row.alert_id
                              ? row.event_id
                              : row.hasRawReference === false
                                ? 'Ref unavailable'
                                : row.raw_reference}
                          </div>
                        </td>
                        <td className="py-3 px-2 font-mono text-[11px] text-text-secondary whitespace-nowrap tabular-nums">
                          <div>{row.timestamp}</div>
                          <div className="text-[10px] text-text-muted max-w-[145px] truncate">
                            {row.streamSeq && row.streamSeq !== `#${row.alert_id}`
                              ? `${row.relativeTime} · ${row.streamSeq}`
                              : row.relativeTime}
                          </div>
                        </td>
                        <td className="py-3 px-2 min-w-[180px] max-w-[245px]">
                          <div
                            className="text-[13px] text-text-primary font-semibold truncate"
                            title={row.event_type}
                          >
                            {row.event_type}
                          </div>
                          <div className="flex flex-wrap items-center gap-1 mt-0.5">
                            <span
                              className="px-1.5 py-0.5 bg-surface-container text-secondary text-[10px] font-mono rounded max-w-[130px] truncate"
                              title={row.tag}
                            >
                              {row.tag}
                            </span>
                            {row.isSimulated && (
                              <span className="px-1.5 py-0.5 bg-secondary/15 text-secondary text-[10px] font-mono rounded shrink-0">
                                SIMULATED
                              </span>
                            )}
                            {row.status === 'proposal_staged' ? (
                              <span className="px-1.5 py-0.5 bg-severity-high/20 text-severity-high text-[10px] font-mono rounded shrink-0">
                                SOAR STAGED
                              </span>
                            ) : row.status === 'false_positive' ? (
                              <span className="px-1.5 py-0.5 bg-surface-container-high text-text-muted text-[10px] font-mono rounded shrink-0">
                                SUPPRESSED
                              </span>
                            ) : (
                              <span className="px-1.5 py-0.5 bg-surface-container text-text-secondary text-[10px] font-mono rounded shrink-0 uppercase">
                                {row.apiStatus ?? row.status}
                              </span>
                            )}
                          </div>
                          <p className="text-text-secondary text-[12px] line-clamp-1 mt-0.5">
                            {row.description}
                          </p>
                        </td>
                        <td className="py-3 px-2 whitespace-nowrap max-w-[140px]">
                          <div
                            className={`font-mono text-[11px] truncate ${
                              row.hasHost === false ? 'text-text-muted' : 'text-text-primary'
                            }`}
                          >
                            {row.hasHost === false ? 'Host unavailable' : row.host}
                          </div>
                          <div className="font-mono text-[10px] text-text-muted flex items-center gap-1 truncate">
                            <span className="material-symbols-outlined text-[12px] text-secondary shrink-0">
                              terminal
                            </span>
                            <span className="truncate">
                              {row.hasSourceTool === false ? 'Source unavailable' : row.source_tool}
                            </span>
                          </div>
                        </td>
                        <td className="py-3 px-2 whitespace-nowrap tabular-nums">
                          <div className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-surface-container font-mono text-[11px]">
                            <span className={`w-2 h-2 rounded-full ${sevStyles.dot}`} />
                            <span className="text-text-primary font-bold">
                              {row.hasAnomalyScore === false ? 'Unscored' : `${row.anomalyScore}/100`}
                            </span>
                          </div>
                        </td>
                        <td
                          className="py-3 px-2 text-right whitespace-nowrap"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className="flex items-center justify-end gap-1">
                            <button
                              type="button"
                              onClick={() => onInspectAlert(row.event_id)}
                              className={`px-2 py-1 rounded font-mono text-[11px] font-semibold transition-colors ${
                                row.severity === 'critical'
                                  ? 'bg-primary text-on-primary hover:bg-secondary-container'
                                  : 'bg-surface-container text-text-primary hover:bg-primary hover:text-on-primary'
                              }`}
                            >
                              Investigate
                            </button>
                            <button
                              type="button"
                              onClick={() => setExpandedId(isExpanded ? null : row.event_id)}
                              aria-label={`Quick triage ${row.event_id}`}
                              title="Quick Triage"
                              className="p-1 rounded text-text-muted hover:text-text-primary hover:bg-surface-container"
                            >
                              <span className="material-symbols-outlined text-[17px]">
                                verified_user
                              </span>
                            </button>
                          </div>
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="bg-surface-container-lowest">
                          <td className="p-4" colSpan={8}>
                            <div className="bg-surface-card p-4 rounded-lg border border-border-subtle/60 flex flex-col gap-4">
                              {/* Threat Detail Panel Header */}
                              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-border-subtle/50">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-primary">
                                    Threat Detail Panel
                                  </span>
                                  <span className="font-mono text-[11px] text-text-primary font-semibold">
                                    {row.event_id}
                                  </span>
                                  {row.alert_id && (
                                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-text-secondary">
                                      Alert ID: {row.alert_id}
                                    </span>
                                  )}
                                  <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-text-muted uppercase">
                                    {row.dataOrigin === 'backend'
                                      ? 'Live Backend Event'
                                      : 'No Live Event Data'}
                                  </span>
                                </div>
                                <button
                                  type="button"
                                  onClick={() => onInspectAlert(row.event_id)}
                                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors self-start sm:self-auto"
                                >
                                  <span className="material-symbols-outlined text-[15px]">
                                    psychology
                                  </span>
                                  <span>Open Full Investigation</span>
                                </button>
                              </div>

                              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                                {/* Left (4 cols): Event Identity, Host/Source, Type/Description & Raw Evidence */}
                                <div className="lg:col-span-4 min-w-0 flex flex-col gap-2.5">
                                  <span className="font-mono text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                                    Event Telemetry & Raw Reference
                                  </span>
                                  <div className="p-3 bg-surface-container-low rounded font-mono text-[11px] text-text-secondary flex flex-col gap-2">
                                    <div className="flex justify-between gap-2">
                                      <span className="text-text-muted shrink-0">Event ID:</span>
                                      <span className="text-text-primary text-right break-all">
                                        {row.event_id}
                                      </span>
                                    </div>
                                    <div className="flex justify-between gap-2">
                                      <span className="text-text-muted shrink-0">Timestamp:</span>
                                      <span className="text-text-primary text-right tabular-nums">
                                        {row.timestamp}
                                      </span>
                                    </div>
                                    <div className="flex justify-between gap-2">
                                      <span className="text-text-muted shrink-0">Host:</span>
                                      <span className="text-text-primary text-right break-all">
                                        {row.hasHost === false ? 'Unavailable' : row.host}
                                      </span>
                                    </div>
                                    <div className="flex justify-between gap-2">
                                      <span className="text-text-muted shrink-0">Source Tool:</span>
                                      <span className="text-text-primary text-right">
                                        {row.hasSourceTool === false ? 'Unavailable' : row.source_tool}
                                      </span>
                                    </div>
                                    <div className="flex justify-between gap-2">
                                      <span className="text-text-muted shrink-0">Evidence Ref:</span>
                                      <span className="text-secondary text-right break-all">
                                        {row.hasRawReference === false
                                          ? 'Unavailable'
                                          : row.raw_reference}
                                      </span>
                                    </div>
                                  </div>

                                  <div className="p-3 bg-surface-container-low rounded flex flex-col gap-1">
                                    <span className="font-mono text-[10px] text-text-muted uppercase">
                                      Event Type & Description
                                    </span>
                                    <span className="text-[12px] font-semibold text-text-primary">
                                      {row.event_type}
                                    </span>
                                    <p className="text-[12px] text-text-secondary leading-relaxed">
                                      {row.description}
                                    </p>
                                  </div>

                                  <div className="p-2.5 bg-surface-container-lowest rounded font-mono text-[10px] text-text-muted overflow-x-auto">
                                    <div className="uppercase text-[9px] font-semibold mb-1">
                                      Raw Event Payload
                                    </div>
                                    <code className="break-all text-text-secondary">
                                      {JSON.stringify(row.rawPayload)}
                                    </code>
                                  </div>
                                </div>

                                {/* Center (5 cols): Strictly Separated Severity, ML Anomaly, Model Version, Status, AI Explanation & Next Steps */}
                                <div className="lg:col-span-5 min-w-0 flex flex-col gap-2.5">
                                  <span className="font-mono text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                                    Classification, ML Score & AI Assessment
                                  </span>

                                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                    <div className="p-2.5 rounded bg-surface-container-low flex flex-col gap-1">
                                      <span className="font-mono text-[10px] text-text-muted uppercase">
                                        Threat Severity
                                      </span>
                                      <span
                                        className={`font-mono text-[12px] font-bold uppercase ${sevStyles.scoreText}`}
                                      >
                                        {row.severity}
                                      </span>
                                    </div>

                                    <div className="p-2.5 rounded bg-surface-container-low flex flex-col gap-1">
                                      <span className="font-mono text-[10px] text-text-muted uppercase">
                                        ML Anomaly Score
                                      </span>
                                      <span className="font-mono text-[12px] font-bold text-text-primary tabular-nums">
                                        {row.hasAnomalyScore === false
                                          ? 'Unavailable (Not scored)'
                                          : `${row.anomalyScore} / 100 (ML-Derived)`}
                                      </span>
                                      <span className="font-mono text-[10px] text-text-muted">
                                        {row.hasAnomalyScore === false
                                          ? 'Rule-based alert · no client fabrication'
                                          : 'Deviation signal · not a confirmed attack'}
                                      </span>
                                    </div>

                                    <div className="p-2.5 rounded bg-surface-container-low flex flex-col gap-1">
                                      <span className="font-mono text-[10px] text-text-muted uppercase">
                                        Model Version
                                      </span>
                                      <span className="font-mono text-[11px] text-text-primary break-all">
                                        {row.modelVersion ?? 'Unavailable'}
                                      </span>
                                    </div>

                                    <div className="p-2.5 rounded bg-surface-container-low flex flex-col gap-1">
                                      <span className="font-mono text-[10px] text-text-muted uppercase">
                                        Investigation Status
                                      </span>
                                      <span className="font-mono text-[11px] text-text-primary uppercase">
                                        {row.investigationStatus ??
                                          row.apiStatus ??
                                          (row.status === 'false_positive'
                                            ? 'suppressed'
                                            : row.status)}
                                      </span>
                                    </div>
                                  </div>

                                  <div className="p-3 rounded bg-surface-container-low flex flex-col gap-1.5">
                                    <div className="flex items-center justify-between gap-2 flex-wrap">
                                      <span className="font-mono text-[10px] font-semibold text-primary uppercase">
                                        AI-Generated Explanation
                                      </span>
                                      <span className="px-1.5 py-0.5 rounded bg-primary/10 text-primary font-mono text-[9px] uppercase">
                                        {row.aiExplanation
                                          ? 'AI-Generated · Verify Evidence'
                                          : row.dataOrigin === 'backend'
                                            ? 'Unavailable on List Endpoint'
                                              : 'Investigation Unavailable'}
                                      </span>
                                    </div>
                                    <p className="text-[12px] text-text-secondary leading-relaxed">
                                      {row.aiExplanation
                                        ? row.aiExplanation
                                        : row.dataOrigin === 'backend'
                                          ? 'No AI explanation attached to /api/alerts payload. Select "Open Full Investigation" to query POST /api/events/{event_id}/analyze.'
                                          : 'No live investigation result is available for this event.'}
                                    </p>
                                  </div>

                                  <div className="p-3 rounded bg-surface-container-low flex flex-col gap-1">
                                    <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                                      Recommended Next Steps
                                    </span>
                                    {row.recommendedSteps && row.recommendedSteps.length > 0 ? (
                                      <ul className="list-disc pl-4 text-[12px] text-text-secondary space-y-1">
                                        {row.recommendedSteps.map((step, idx) => (
                                          <li key={idx}>{step}</li>
                                        ))}
                                      </ul>
                                    ) : (
                                      <p className="font-mono text-[11px] text-text-muted">
                                        No backend next-step recommendations provided for this alert.
                                      </p>
                                    )}
                                  </div>
                                </div>

                                {/* Right (3 cols): Context-Aware Triage Actions */}
                                <div className="lg:col-span-3 min-w-0 flex flex-col justify-between gap-2.5">
                                  <div className="flex flex-col gap-1.5">
                                    <span className="font-mono text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                                      Investigation Actions
                                    </span>
                                    {row.dataOrigin === 'backend' && !canMutateBackend ? (
                                      <div className="p-3 rounded bg-surface-container-low border border-border-subtle/50 flex flex-col gap-2">
                                        <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-severity-medium uppercase">
                                          <span className="material-symbols-outlined text-[15px]">
                                            {authSupported ? 'lock' : 'link_off'}
                                          </span>
                                          <span>
                                            {authSupported
                                              ? 'Analyst Sign-In Required'
                                              : 'Read-Only Backend Stream'}
                                          </span>
                                        </div>
                                        <p className="text-[11px] text-text-secondary leading-relaxed">
                                          {authSupported
                                            ? 'Sign in with an Analyst or Admin session to update alert status or stage dry-run SOAR containment proposals.'
                                            : 'Connected FastAPI backend exposes read-only /api/alerts; /api/auth and SOAR write routes are unavailable.'}
                                        </p>
                                        {authSupported && onOpenAuth && (
                                          <button
                                            type="button"
                                            onClick={onOpenAuth}
                                            className="mt-1 px-2.5 py-1.5 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors self-start"
                                          >
                                            Sign In to Triage
                                          </button>
                                        )}
                                      </div>
                                    ) : (
                                      <p className="text-[12px] text-text-muted">
                                        {row.dataOrigin === 'backend'
                                          ? 'Authenticated FastAPI triage & dry-run SOAR staging:'
                                          : 'Persistent triage is unavailable without a live backend.'}
                                      </p>
                                    )}
                                  </div>

                                  <div className="flex flex-col gap-1.5">
                                    <button
                                      type="button"
                                      onClick={() => onInspectAlert(row.event_id)}
                                      className="w-full py-2 px-3 bg-primary text-on-primary rounded text-[12px] font-semibold hover:bg-secondary transition-colors flex items-center justify-between"
                                    >
                                      <span className="flex items-center gap-1.5">
                                        <span className="material-symbols-outlined text-[16px]">
                                          manage_search
                                        </span>
                                        <span>Inspect Threat Dossier</span>
                                      </span>
                                      <span className="font-mono text-[10px]">VIEW</span>
                                    </button>

                                    {canMutateBackend && (
                                      <>
                                        <button
                                          type="button"
                                          onClick={() => onQuickAction(row.event_id, 'isolate')}
                                          className="w-full py-2 px-3 bg-error-container text-on-error-container rounded text-[12px] font-semibold hover:bg-severity-critical hover:text-text-primary transition-colors flex items-center justify-between gap-2"
                                        >
                                          <span className="flex items-center gap-1.5 min-w-0 flex-1">
                                            <span className="material-symbols-outlined text-[16px] shrink-0">
                                              block
                                            </span>
                                            <span className="truncate">Stage Isolation: {row.hostKey}</span>
                                          </span>
                                          <span className="font-mono text-[10px] shrink-0 whitespace-nowrap ml-1">
                                            DRY-RUN
                                          </span>
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() => onQuickAction(row.event_id, 'revoke')}
                                          className="w-full py-2 px-3 bg-surface-container text-text-primary rounded text-[12px] hover:bg-surface-hover transition-colors flex items-center justify-between"
                                        >
                                          <span className="flex items-center gap-1.5">
                                            <span className="material-symbols-outlined text-[16px] text-secondary">
                                              badge
                                            </span>
                                            <span>
                                              {row.attributes.sessionTty ===
                                              'Not provided by /api/alerts'
                                                ? 'Stage Session Review'
                                                : `Stage Session Review (${row.attributes.sessionTty})`}
                                            </span>
                                          </span>
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() =>
                                            onQuickAction(row.event_id, 'false_positive')
                                          }
                                          className="w-full py-2 px-3 bg-surface-container text-text-secondary rounded text-[12px] hover:text-text-primary hover:bg-surface-hover transition-colors flex items-center justify-between"
                                        >
                                          <span className="flex items-center gap-1.5">
                                            <span className="material-symbols-outlined text-[16px]">
                                              visibility_off
                                            </span>
                                            <span>Mark False Positive</span>
                                          </span>
                                        </button>
                                      </>
                                    )}
                                  </div>
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination & View Controls */}
        <div className="px-4 py-2.5 bg-surface-container-low flex flex-col sm:flex-row items-center justify-between gap-3 select-none">
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-mono text-[11px] text-text-secondary tabular-nums">
              Showing{' '}
              <span className="text-text-primary font-bold">
                {filteredAlerts.length === 0 ? 0 : (safePage - 1) * pageSize + 1} -{' '}
                {Math.min(safePage * pageSize, filteredAlerts.length)}
              </span>{' '}
              of <span className="text-text-primary font-bold">{filteredAlerts.length}</span> loaded
              {totalCount !== null && totalCount > alerts.length
                ? ` (${totalCount.toLocaleString()} total in API)`
                : ' alerts'}
            </span>
            <div className="flex items-center gap-1.5">
              <span className="font-mono text-[11px] text-text-muted">Per page:</span>
              <select
                aria-label="Rows per page"
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setCurrentPage(1);
                }}
                className="bg-surface-container text-text-primary rounded font-mono text-[11px] px-1.5 py-0.5 focus:outline-none"
              >
                <option value={5}>5</option>
                <option value={10}>10</option>
                <option value={25}>25</option>
                <option value={50}>50</option>
              </select>
            </div>
            {totalCount !== null &&
              totalCount > alerts.length &&
              dataOrigin === 'backend' &&
              onLoadMoreAlerts && (
                <button
                  type="button"
                  disabled={loadingMoreAlerts}
                  onClick={onLoadMoreAlerts}
                  className="px-2.5 py-1 rounded bg-primary/15 text-primary border border-primary/30 hover:bg-primary hover:text-on-primary font-mono text-[11px] font-semibold transition-colors disabled:opacity-50"
                >
                  {loadingMoreAlerts
                    ? 'Loading older alerts...'
                    : `Load Older Alerts (+${Math.min(200, totalCount - alerts.length)})`}
                </button>
              )}
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
              className="px-2.5 py-1 rounded bg-surface-container text-text-secondary hover:text-text-primary hover:bg-surface-hover font-mono text-[11px] flex items-center gap-1 disabled:opacity-40"
            >
              <span className="material-symbols-outlined text-[14px]">arrow_back</span>
              <span>Prev</span>
            </button>
            <div className="flex items-center gap-1 font-mono text-[11px] px-1">
              {(() => {
                const pages: Array<number | 'ellipsis-left' | 'ellipsis-right'> = [];
                if (totalPages <= 7) {
                  for (let i = 1; i <= totalPages; i += 1) pages.push(i);
                } else {
                  pages.push(1);
                  if (safePage > 3) pages.push('ellipsis-left');
                  const start = Math.max(2, safePage - 1);
                  const end = Math.min(totalPages - 1, safePage + 1);
                  for (let i = start; i <= end; i += 1) pages.push(i);
                  if (safePage < totalPages - 2) pages.push('ellipsis-right');
                  pages.push(totalPages);
                }
                return pages.map((entry) =>
                  typeof entry === 'number' ? (
                    <button
                      key={entry}
                      type="button"
                      onClick={() => setCurrentPage(entry)}
                      className={`min-w-6 h-6 px-1.5 rounded flex items-center justify-center ${
                        entry === safePage
                          ? 'bg-primary text-on-primary font-bold'
                          : 'bg-surface-container text-text-secondary hover:text-text-primary'
                      }`}
                    >
                      {entry}
                    </button>
                  ) : (
                    <span key={entry} className="px-1 text-text-muted">
                      …
                    </span>
                  )
                );
              })()}
            </div>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
              className="px-2.5 py-1 rounded bg-surface-container text-text-secondary hover:text-text-primary hover:bg-surface-hover font-mono text-[11px] flex items-center gap-1 disabled:opacity-40"
            >
              <span>Next</span>
              <span className="material-symbols-outlined text-[14px]">arrow_forward</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
