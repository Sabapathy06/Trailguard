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
import { getSeverityGuide } from '../utils/uxHelpers';

interface AlertsViewProps {
  alerts: AlertEvent[];
  systemStatus: SystemStatus;
  dataOrigin: DataOrigin;
  totalCount?: number | null;
  hasMoreAlerts?: boolean;
  loadingOlderAlerts?: boolean;
  onLoadOlderAlerts?: () => void;
  isLoading: boolean;
  apiError: string | null;
  initialSeverityFilter: Severity | 'all';
  initialSearchQuery?: string;
  autoRefresh: boolean;
  onToggleAutoRefresh: () => void;
  onInspectAlert: (alertId: string) => void;
  onQuickAction: (alertId: string, action: 'isolate' | 'revoke' | 'false_positive') => void;
  onRetry?: () => void;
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
  hasMoreAlerts = false,
  loadingOlderAlerts = false,
  onLoadOlderAlerts,
  isLoading,
  apiError,
  initialSeverityFilter,
  initialSearchQuery = '',
  autoRefresh,
  onToggleAutoRefresh,
  onInspectAlert,
  onQuickAction,
  onRetry,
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
      onToast(`Exported ${filteredAlerts.length} alert records to CSV.`, 'primary');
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
  const isAuthError = Boolean(
    apiError && /\b401\b|auth_required|invalid_token|unauthorized/i.test(apiError)
  );

  return (
    <div className="flex flex-col w-full px-4 sm:px-6 pb-8 max-w-[1720px] mx-auto">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3 pt-5 pb-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-[28px] sm:text-[32px] leading-[36px] sm:leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            Alerts
          </h1>
          <p className="text-[14px] text-text-secondary max-w-2xl">
            Review detected security events, filter by severity or host, and expand any row for a
            plain-language 8-question checklist before taking action.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onToggleAutoRefresh}
            className="inline-flex items-center gap-1.5 px-3 py-2 min-h-[36px] bg-surface-card border border-border-subtle rounded-lg text-[12px] font-medium text-text-secondary hover:text-text-primary transition-colors whitespace-nowrap"
          >
            <span
              className={`w-2 h-2 rounded-full ${
                autoRefresh && isBackendConnected ? 'bg-status-operational' : 'bg-text-muted'
              }`}
            />
            <span>{autoRefresh ? 'Auto-refresh on (10s)' : 'Auto-refresh paused'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-2 min-h-[36px] bg-surface-card border border-border-subtle text-text-primary rounded-lg text-[12px] font-medium hover:bg-surface-hover transition-colors whitespace-nowrap"
          >
            <span className="material-symbols-outlined text-[18px] text-text-secondary">
              {exporting ? 'downloading' : 'download'}
            </span>
            <span>{exporting ? 'Exporting...' : 'Export CSV'}</span>
          </button>
        </div>
      </div>

      {/* Data Provenance / Error Notice */}
      <div
        role={apiError ? 'alert' : undefined}
        className={`p-3 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-3 border ${
          apiError
            ? 'bg-severity-high/10 border-severity-high/30'
            : 'bg-surface-card border-border-subtle/70'
        }`}
      >
        <div className="flex items-start sm:items-center gap-2.5 min-w-0">
          <span
            className={`material-symbols-outlined text-[20px] shrink-0 ${
              apiError ? 'text-severity-high' : 'text-secondary'
            }`}
          >
            {apiError ? 'error_outline' : 'info'}
          </span>
          <p className="text-[13px] text-text-secondary min-w-0">
            <strong className={apiError ? 'text-severity-high' : 'text-text-primary'}>
              {apiError
                ? dataOrigin === 'backend'
                  ? 'Alerts request failed:'
                  : 'Backend alerts unavailable:'
                : dataOrigin === 'backend'
                  ? 'Live alert stream:'
                  : 'No live data:'}
            </strong>{' '}
            {apiError
              ? apiError
              : dataOrigin === 'backend'
                ? 'Fields not supplied by the backend (such as host, source tool, or evidence reference) are clearly labeled Unavailable.'
                : 'Connect the FastAPI backend to load real security alerts.'}
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {isAuthError && authSupported && onOpenAuth && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
            >
              <span className="material-symbols-outlined text-[15px]">login</span>
              <span>Sign in</span>
            </button>
          )}
          {onRetry && (apiError || dataOrigin !== 'backend') && (
            <button
              type="button"
              onClick={onRetry}
              disabled={isLoading}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors disabled:opacity-60"
            >
              <span className={`material-symbols-outlined text-[15px] ${isLoading ? 'animate-spin' : ''}`}>
                refresh
              </span>
              <span>{isLoading ? 'Retrying...' : 'Retry'}</span>
            </button>
          )}
        </div>
      </div>

      {/* KPI Summary Cards */}
      {(() => {
        const kpiUnavailable =
          (isLoading || (Boolean(apiError) && isBackendConnected)) && alerts.length === 0;
        return (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 mt-3">
            <div className="bg-surface-card border border-border-subtle/70 p-4 rounded-xl flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-medium text-text-secondary">
                  Total alerts loaded
                </span>
                <span className="material-symbols-outlined text-secondary text-[18px]">
                  dynamic_feed
                </span>
              </div>
              <div className="flex items-baseline gap-2">
                <span className="text-[24px] font-bold text-text-primary tabular-nums">
                  {kpiUnavailable ? '—' : alerts.length.toLocaleString()}
                </span>
                <span className="text-[12px] text-text-muted">
                  {dataOrigin === 'backend' ? 'live backend' : 'no live data'}
                </span>
              </div>
              <span className="text-[12px] text-text-muted">
                {kpiUnavailable
                  ? 'Unavailable while loading or on error'
                  : totalCount !== null && dataOrigin === 'backend' && totalCount > alerts.length
                    ? `${timeScopedAlerts.length} visible · ${totalCount.toLocaleString()} total in API`
                    : `${timeScopedAlerts.length} visible in last ${timeRange}`}
              </span>
            </div>

            <div className="bg-surface-card border border-border-subtle/70 p-4 rounded-xl flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-medium text-text-secondary">
                  Critical &amp; high priority
                </span>
                <span className="material-symbols-outlined text-severity-critical text-[18px]">
                  crisis_alert
                </span>
              </div>
              <div className="text-[24px] font-bold text-severity-critical tabular-nums">
                {kpiUnavailable ? '—' : criticalCount + highCount}
              </div>
              <span className="text-[12px] text-text-secondary tabular-nums">
                {kpiUnavailable ? '—' : criticalCount} critical · {kpiUnavailable ? '—' : highCount} high
              </span>
            </div>

            <div className="bg-surface-card border border-border-subtle/70 p-4 rounded-xl flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-medium text-text-secondary">
                  High anomaly score (&ge;70)
                </span>
                <span className="material-symbols-outlined text-secondary text-[18px]">
                  psychology
                </span>
              </div>
              <div className="text-[24px] font-bold text-text-primary tabular-nums">
                {kpiUnavailable ? '—' : anomaliesScoredCount}
              </div>
              <span className="text-[12px] text-text-muted">
                Unusual deviation signal — verify before acting
              </span>
            </div>

            <div className="bg-surface-card border border-border-subtle/70 p-4 rounded-xl flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-medium text-text-secondary">
                  Suppressed / false positive
                </span>
                <span className="material-symbols-outlined text-status-operational text-[18px]">
                  filter_alt_off
                </span>
              </div>
              <div className="text-[24px] font-bold text-status-operational tabular-nums">
                {kpiUnavailable ? '—' : `${suppressedRatePct}%`}
              </div>
              <span className="text-[12px] text-text-muted tabular-nums">
                {kpiUnavailable ? '—' : suppressedCount} events marked noise
              </span>
            </div>
          </div>
        );
      })()}

      {/* Tabs */}
      <div className="mt-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1 sm:pb-0">
          {[
            { id: 'all' as AlertTab, label: 'All alerts', count: alerts.length },
            { id: 'review' as AlertTab, label: 'Needs review', count: reviewCount },
            { id: 'suppressed' as AlertTab, label: 'Suppressed', count: suppressedCount },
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
                className={`px-3.5 py-2 min-h-[38px] rounded-lg text-[13px] transition-colors inline-flex items-center gap-2 whitespace-nowrap ${
                  active
                    ? 'font-semibold bg-surface-hover text-primary border border-primary/30'
                    : 'text-text-secondary hover:text-text-primary hover:bg-surface-card border border-transparent'
                }`}
              >
                <span>{tab.label}</span>
                <span className="font-mono text-[12px] text-text-muted tabular-nums">
                  {tab.count}
                </span>
              </button>
            );
          })}
        </div>

        <span className="text-[12px] text-text-muted">
          Sorted by <strong className="text-text-primary capitalize">{sortField}</strong> (
          {sortDirection === 'asc' ? 'ascending' : 'descending'})
        </span>
      </div>

      {/* Search & Filters */}
      <div className="mt-2 p-3 bg-surface-card border border-border-subtle/70 rounded-xl flex flex-col md:flex-row gap-2.5 items-stretch md:items-center justify-between">
        <div className="relative flex-1 min-w-[220px]">
          <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-text-muted text-[18px]">
            search
          </span>
          <input
            ref={searchInputRef}
            type="text"
            aria-label="Search alerts by ID, host, source tool, or description"
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value);
              setCurrentPage(1);
            }}
            placeholder="Search by alert ID, host, source tool, description..."
            className="w-full pl-9 pr-4 py-2 min-h-[38px] bg-surface-container-low text-text-primary placeholder:text-text-muted text-[13px] rounded-lg border border-transparent focus:border-primary/40 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value as Severity | 'all');
                setCurrentPage(1);
              }}
              className="appearance-none pl-3 pr-8 py-2 min-h-[38px] bg-surface-container-low text-text-primary rounded-lg text-[12px] focus:outline-none cursor-pointer"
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
              className="appearance-none pl-3 pr-8 py-2 min-h-[38px] bg-surface-container-low text-text-primary rounded-lg text-[12px] focus:outline-none cursor-pointer"
            >
              <option value="all">Source: All</option>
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
              className="appearance-none pl-3 pr-8 py-2 min-h-[38px] bg-surface-container-low text-text-primary rounded-lg text-[12px] focus:outline-none cursor-pointer"
            >
              <option value="all">Host: All</option>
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
              className="appearance-none pl-3 pr-8 py-2 min-h-[38px] bg-surface-container-low text-text-primary rounded-lg text-[12px] focus:outline-none cursor-pointer"
            >
              <option value="7d">Last 7 days</option>
              <option value="24h">Last 24 hours</option>
              <option value="1h">Last 1 hour</option>
            </select>
            <span className="material-symbols-outlined pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-text-muted text-[16px]">
              schedule
            </span>
          </div>

          <button
            type="button"
            onClick={handleResetFilters}
            aria-label="Reset filters"
            className="inline-flex items-center gap-1 px-2.5 py-2 min-h-[38px] bg-surface-container-low text-text-secondary hover:text-text-primary rounded-lg text-[12px] transition-colors"
          >
            <span className="material-symbols-outlined text-[16px]">replay</span>
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Alerts Data Table */}
      <div className="mt-3 bg-surface-card border border-border-subtle/70 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px] min-w-[760px]">
            <thead>
              <tr className="bg-surface-container-low text-[12px] text-text-secondary font-medium select-none">
                <th className="py-3 px-2 w-10 text-center">
                  <span className="sr-only">Expand row</span>
                </th>
                <th
                  className="py-3 px-3"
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
                    className="inline-flex items-center gap-1 hover:text-text-primary font-medium whitespace-nowrap"
                  >
                    <span>Severity</span>
                    {renderSortIcon('severity')}
                  </button>
                </th>
                <th
                  className="py-3 px-3"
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
                    className="inline-flex items-center gap-1 hover:text-text-primary font-medium whitespace-nowrap"
                  >
                    <span>Alert ID</span>
                    {renderSortIcon('id')}
                  </button>
                </th>
                <th
                  className="py-3 px-3"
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
                    className="inline-flex items-center gap-1 hover:text-text-primary font-medium whitespace-nowrap"
                  >
                    <span>Time</span>
                    {renderSortIcon('timestamp')}
                  </button>
                </th>
                <th className="py-3 px-3">Summary</th>
                <th
                  className="py-3 px-3"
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
                    className="inline-flex items-center gap-1 hover:text-text-primary font-medium whitespace-nowrap"
                  >
                    <span>Host / source</span>
                    {renderSortIcon('host')}
                  </button>
                </th>
                <th
                  className="py-3 px-3"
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
                    className="inline-flex items-center gap-1 hover:text-text-primary font-medium whitespace-nowrap"
                  >
                    <span>Score</span>
                    {renderSortIcon('anomalyScore')}
                  </button>
                </th>
                <th className="py-3 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody
              aria-busy={isLoading ? 'true' : undefined}
              className="divide-y divide-border-subtle/50"
            >
              {isLoading && alerts.length === 0 ? (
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
                        error_outline
                      </span>
                      <p className="text-[14px] font-semibold text-text-primary">
                        Unable to load security alerts
                      </p>
                      <p className="text-[13px] text-text-secondary max-w-md break-words">
                        {apiError}
                      </p>
                      <div className="flex items-center gap-2 mt-2">
                        {isAuthError && authSupported && onOpenAuth && (
                          <button
                            type="button"
                            onClick={onOpenAuth}
                            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
                          >
                            <span className="material-symbols-outlined text-[16px]">login</span>
                            <span>Sign in</span>
                          </button>
                        )}
                        {onRetry && (
                          <button
                            type="button"
                            onClick={onRetry}
                            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover text-[12px] font-semibold transition-colors"
                          >
                            <span className="material-symbols-outlined text-[16px]">refresh</span>
                            <span>Retry</span>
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
                      <p className="text-[14px] font-semibold text-text-primary">
                        {dataOrigin === 'backend'
                          ? 'No security alerts returned yet'
                          : 'No live alert records available'}
                      </p>
                      <p className="text-[13px] text-text-secondary max-w-md">
                        {dataOrigin === 'backend'
                          ? 'The backend connected cleanly and returned 0 stored alerts.'
                          : 'Connect the FastAPI backend to inspect live security alerts.'}
                      </p>
                      {onRetry && (
                        <button
                          type="button"
                          onClick={onRetry}
                          className="mt-1 px-3.5 py-2 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover text-[12px] font-semibold"
                        >
                          Refresh alerts
                        </button>
                      )}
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
                      <p className="text-[14px] font-semibold text-text-primary">
                        No alerts match your current filters
                      </p>
                      <button
                        type="button"
                        onClick={handleResetFilters}
                        className="mt-1 px-3.5 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold"
                      >
                        Reset filters
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                pagedAlerts.map((row) => {
                  const isExpanded = expandedId === row.event_id;
                  const guide = getSeverityGuide(row.severity);
                  const mitreText = row.tag || 'Not mapped';
                  const userText =
                    row.attributes?.userTarget && !/not provided/i.test(row.attributes.userTarget)
                      ? row.attributes.userTarget
                      : 'Not provided';
                  const ipText =
                    row.attributes?.originIp && !/not provided/i.test(row.attributes.originIp)
                      ? row.attributes.originIp
                      : 'Not provided';
                  const hostText = row.hasHost === false ? 'Not provided' : row.host;
                  const sourceText = row.hasSourceTool === false ? 'Not provided' : row.source_tool;
                  const evidenceText =
                    row.hasRawReference === false ? 'Not provided' : row.raw_reference;
                  const statusLabel =
                    row.status === 'proposal_staged'
                      ? 'Action staged'
                      : row.status === 'false_positive'
                        ? 'Suppressed'
                        : (row.apiStatus ?? row.status);

                  return (
                    <React.Fragment key={row.event_id}>
                      <tr
                        onClick={() => setExpandedId(isExpanded ? null : row.event_id)}
                        className={`transition-colors group cursor-pointer ${
                          isExpanded
                            ? 'bg-surface-container-low'
                            : 'bg-surface-card hover:bg-surface-hover/70'
                        }`}
                      >
                        <td className="py-3 px-2 text-center">
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            aria-label={`Toggle checklist details for ${row.event_id}`}
                            className="text-text-muted group-hover:text-primary"
                          >
                            <span className="material-symbols-outlined text-[18px]">
                              {isExpanded ? 'expand_more' : 'chevron_right'}
                            </span>
                          </button>
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap">
                          <span className={`inline-flex items-center gap-1.5 text-[12px] font-semibold ${guide.toneClass}`}>
                            <span className={`w-2 h-2 rounded-full ${guide.dotClass}`} />
                            {guide.label}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-mono text-[12px] text-primary whitespace-nowrap max-w-[160px]">
                          <div className="truncate" title={row.alert_id ?? row.event_id}>
                            {row.alert_id ?? row.event_id}
                          </div>
                          <div className="text-[11px] text-text-muted truncate">
                            {row.alert_id ? row.event_id : evidenceText}
                          </div>
                        </td>
                        <td className="py-3 px-3 text-[12px] text-text-secondary whitespace-nowrap tabular-nums">
                          <div>{row.timestamp}</div>
                          <div className="text-[11px] text-text-muted">{row.relativeTime}</div>
                        </td>
                        <td className="py-3 px-3 min-w-[200px] max-w-[300px]">
                          <div className="flex items-center gap-2">
                            <span className="text-[13px] font-semibold text-text-primary truncate">
                              {row.event_type}
                            </span>
                            {row.isSimulated && (
                              <span className="text-[11px] text-secondary font-medium shrink-0">
                                Simulated
                              </span>
                            )}
                          </div>
                          <p className="text-[12px] text-text-secondary line-clamp-1 mt-0.5">
                            {row.description}
                          </p>
                          <span className="text-[11px] text-text-muted">
                            {row.tag} · {statusLabel}
                          </span>
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap max-w-[150px]">
                          <div className="font-mono text-[12px] text-text-primary truncate">
                            {hostText}
                          </div>
                          <div className="text-[11px] text-text-muted truncate">{sourceText}</div>
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap tabular-nums font-mono text-[12px] text-text-primary">
                          {row.hasAnomalyScore === false ? 'Unscored' : `${row.anomalyScore}/100`}
                        </td>
                        <td
                          className="py-3 px-3 text-right whitespace-nowrap"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <button
                            type="button"
                            onClick={() => onInspectAlert(row.event_id)}
                            className={`px-3 py-1.5 rounded-lg text-[12px] font-semibold transition-colors ${
                              row.severity === 'critical'
                                ? 'bg-primary text-on-primary hover:bg-secondary'
                                : 'bg-surface-container text-text-primary hover:bg-primary hover:text-on-primary'
                            }`}
                          >
                            Investigate
                          </button>
                        </td>
                      </tr>

                      {/* 8-Question Analyst Checklist Detail Panel */}
                      {isExpanded && (
                        <tr className="bg-surface-container-lowest">
                          <td className="p-4 sm:p-5" colSpan={8}>
                            <div className="bg-surface-card p-4 sm:p-5 rounded-xl border border-border-subtle/70 flex flex-col gap-4">
                              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-border-subtle/60">
                                <div>
                                  <div className="flex items-center gap-2 flex-wrap">
                                    <h3 className="text-[15px] font-semibold text-text-primary">
                                      Alert checklist: {row.event_type}
                                    </h3>
                                    <span className={`text-[12px] font-semibold ${guide.toneClass}`}>
                                      {guide.label} · {guide.actionSummary}
                                    </span>
                                  </div>
                                  <p className="text-[12px] text-text-muted mt-0.5 font-mono">
                                    Event {row.event_id}
                                    {row.alert_id ? ` · Alert ${row.alert_id}` : ''} ·{' '}
                                    {row.dataOrigin === 'backend' ? 'Live backend record' : 'No live event data'}
                                  </p>
                                </div>
                                <button
                                  type="button"
                                  onClick={() => onInspectAlert(row.event_id)}
                                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors self-start sm:self-auto"
                                >
                                  <span className="material-symbols-outlined text-[16px]">
                                    psychology
                                  </span>
                                  <span>Open AI Investigation</span>
                                </button>
                              </div>

                              {/* 8-Question Grid */}
                              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
                                {/* 1. What happened? */}
                                <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-1">
                                  <span className="text-[12px] font-semibold text-primary">
                                    1. What happened?
                                  </span>
                                  <p className="text-[13px] text-text-primary font-medium">
                                    {row.event_type}
                                  </p>
                                  <p className="text-[12px] text-text-secondary leading-relaxed">
                                    {row.description}
                                  </p>
                                </div>

                                {/* 2. Why was it detected? */}
                                <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-1">
                                  <span className="text-[12px] font-semibold text-primary">
                                    2. Why was it detected?
                                  </span>
                                  <p className="text-[12px] text-text-primary">
                                    Rule / tag: <strong className="font-mono">{row.tag}</strong>
                                  </p>
                                  <p className="text-[12px] text-text-secondary leading-relaxed">
                                    {row.hasAnomalyScore === false
                                      ? 'Triggered by detection rules (no ML anomaly score provided).'
                                      : `ML anomaly score ${row.anomalyScore}/100 (${row.modelVersion ?? 'model version not provided'}). A high score means unusual activity, not a confirmed attack.`}
                                  </p>
                                </div>

                                {/* 3. How severe is it? */}
                                <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-1">
                                  <span className="text-[12px] font-semibold text-primary">
                                    3. How severe is it?
                                  </span>
                                  <p className={`text-[13px] font-semibold ${guide.toneClass}`}>
                                    {guide.label} — {guide.actionSummary}
                                  </p>
                                  <p className="text-[12px] text-text-secondary leading-relaxed">
                                    {guide.plainDescription}
                                  </p>
                                </div>

                                {/* 4. Host, user, or IP involved */}
                                <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-1.5 text-[12px]">
                                  <span className="font-semibold text-primary">
                                    4. Host, user, or IP involved
                                  </span>
                                  <div className="flex justify-between gap-2">
                                    <span className="text-text-muted">Host:</span>
                                    <span className="font-mono text-text-primary break-all text-right">
                                      {hostText}
                                    </span>
                                  </div>
                                  <div className="flex justify-between gap-2">
                                    <span className="text-text-muted">User:</span>
                                    <span className="font-mono text-text-primary break-all text-right">
                                      {userText}
                                    </span>
                                  </div>
                                  <div className="flex justify-between gap-2">
                                    <span className="text-text-muted">Source IP:</span>
                                    <span className="font-mono text-text-primary break-all text-right">
                                      {ipText}
                                    </span>
                                  </div>
                                  <div className="flex justify-between gap-2">
                                    <span className="text-text-muted">Source tool:</span>
                                    <span className="text-text-primary text-right">{sourceText}</span>
                                  </div>
                                </div>

                                {/* 5. Evidence available */}
                                <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-1">
                                  <span className="text-[12px] font-semibold text-primary">
                                    5. What evidence is available?
                                  </span>
                                  <p className="text-[12px] text-text-secondary">
                                    Reference:{' '}
                                    <span className="font-mono text-text-primary break-all">
                                      {evidenceText}
                                    </span>
                                  </p>
                                  <p className="text-[12px] text-text-secondary tabular-nums">
                                    Recorded: {row.timestamp}
                                  </p>
                                  <p className="text-[12px] text-text-muted leading-snug">
                                    {row.aiExplanation
                                      ? row.aiExplanation
                                      : 'Open AI Investigation to request full correlation and evidence notes.'}
                                  </p>
                                </div>

                                {/* 6. MITRE ATT&CK technique */}
                                <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-1">
                                  <span className="text-[12px] font-semibold text-primary">
                                    6. Associated MITRE ATT&amp;CK technique
                                  </span>
                                  <p className="text-[13px] font-mono text-text-primary break-words">
                                    {mitreText}
                                  </p>
                                  <p className="text-[12px] text-text-muted leading-relaxed">
                                    Maps observed behavior to common adversary tactics for faster
                                    investigation.
                                  </p>
                                </div>

                                {/* 7. Next steps */}
                                <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-1">
                                  <span className="text-[12px] font-semibold text-primary">
                                    7. What to investigate next
                                  </span>
                                  {row.recommendedSteps && row.recommendedSteps.length > 0 ? (
                                    <ul className="list-disc pl-4 text-[12px] text-text-secondary space-y-1">
                                      {row.recommendedSteps.map((step, idx) => (
                                        <li key={idx}>{step}</li>
                                      ))}
                                    </ul>
                                  ) : (
                                    <p className="text-[12px] text-text-secondary leading-relaxed">
                                      Check the host&apos;s recent events, open AI Investigation for
                                      correlation, and escalate to an Incident if suspicious activity
                                      is confirmed.
                                    </p>
                                  )}
                                </div>

                                {/* 8. Permitted actions */}
                                <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-2">
                                  <span className="text-[12px] font-semibold text-primary">
                                    8. Permitted actions
                                  </span>
                                  {canMutateBackend ? (
                                    <div className="flex flex-col gap-1.5">
                                      <button
                                        type="button"
                                        onClick={() => onQuickAction(row.event_id, 'isolate')}
                                        className="w-full py-1.5 px-2.5 bg-error-container text-on-error-container rounded-lg text-[12px] font-semibold hover:opacity-90 transition-opacity flex items-center justify-between gap-2"
                                      >
                                        <span className="truncate">Stage host isolation</span>
                                        <span className="text-[11px] shrink-0">Dry-run</span>
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => onQuickAction(row.event_id, 'revoke')}
                                        className="w-full py-1.5 px-2.5 bg-surface-container text-text-primary rounded-lg text-[12px] hover:bg-surface-hover transition-colors text-left"
                                      >
                                        Stage session review
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          onQuickAction(row.event_id, 'false_positive')
                                        }
                                        className="w-full py-1.5 px-2.5 bg-surface-container text-text-secondary rounded-lg text-[12px] hover:text-text-primary hover:bg-surface-hover transition-colors text-left"
                                      >
                                        Mark as false positive
                                      </button>
                                    </div>
                                  ) : (
                                    <div className="flex flex-col gap-2">
                                      <p className="text-[12px] text-text-secondary leading-relaxed">
                                        {authSupported
                                          ? 'Sign in with an Analyst or Admin account to stage response actions or mark false positives.'
                                          : 'Backend connection is read-only. You can still inspect the alert and export CSV.'}
                                      </p>
                                      {authSupported && onOpenAuth && (
                                        <button
                                          type="button"
                                          onClick={onOpenAuth}
                                          className="self-start px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
                                        >
                                          Sign in to triage
                                        </button>
                                      )}
                                    </div>
                                  )}
                                </div>
                              </div>

                              {/* Technical details disclosure (raw JSON tucked away) */}
                              <details className="rounded-lg bg-surface-container-lowest border border-border-subtle/50">
                                <summary className="cursor-pointer px-3.5 py-2.5 text-[12px] font-medium text-text-secondary hover:text-text-primary select-none">
                                  Technical details (raw JSON payload)
                                </summary>
                                <pre className="px-3.5 pb-3.5 pt-1 text-[11px] font-mono text-text-secondary overflow-x-auto max-h-60 whitespace-pre-wrap break-all">
                                  {JSON.stringify(row.rawPayload, null, 2)}
                                </pre>
                              </details>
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

        {/* Pagination */}
        <div className="px-4 py-3 bg-surface-container-low flex flex-col sm:flex-row items-center justify-between gap-3 select-none">
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-[12px] text-text-secondary tabular-nums">
              Showing{' '}
              <strong className="text-text-primary">
                {filteredAlerts.length === 0 ? 0 : (safePage - 1) * pageSize + 1}–
                {Math.min(safePage * pageSize, filteredAlerts.length)}
              </strong>{' '}
              of <strong className="text-text-primary">{filteredAlerts.length}</strong> alerts
              {totalCount !== null && dataOrigin === 'backend' && totalCount > alerts.length
                ? ` (${totalCount.toLocaleString()} total in API)`
                : ''}
            </span>
            <label className="inline-flex items-center gap-1.5 text-[12px] text-text-muted">
              <span>Per page</span>
              <select
                aria-label="Rows per page"
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setCurrentPage(1);
                }}
                className="bg-surface-container text-text-primary rounded text-[12px] px-2 py-1 focus:outline-none"
              >
                <option value={5}>5</option>
                <option value={10}>10</option>
                <option value={25}>25</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
            </label>
            {(hasMoreAlerts ||
              (totalCount !== null && dataOrigin === 'backend' && totalCount > alerts.length)) &&
              onLoadOlderAlerts && (
                <button
                  type="button"
                  disabled={loadingOlderAlerts}
                  onClick={onLoadOlderAlerts}
                  className="px-3 py-1.5 rounded-lg bg-surface-card border border-border-subtle text-primary hover:bg-surface-hover text-[12px] font-medium flex items-center gap-1.5 disabled:opacity-60"
                >
                  <span
                    className={`material-symbols-outlined text-[15px] ${
                      loadingOlderAlerts ? 'animate-spin' : ''
                    }`}
                  >
                    {loadingOlderAlerts ? 'sync' : 'history'}
                  </span>
                  <span>
                    {loadingOlderAlerts
                      ? 'Loading older alerts...'
                      : totalCount !== null && totalCount > alerts.length
                        ? `Load older (${(totalCount - alerts.length).toLocaleString()} more)`
                        : 'Load older alerts'}
                  </span>
                </button>
              )}
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
              className="px-3 py-1.5 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary hover:bg-surface-hover text-[12px] inline-flex items-center gap-1 disabled:opacity-40"
            >
              <span className="material-symbols-outlined text-[15px]">arrow_back</span>
              <span>Prev</span>
            </button>
            <span className="text-[12px] text-text-secondary px-2 tabular-nums">
              Page {safePage} of {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
              className="px-3 py-1.5 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary hover:bg-surface-hover text-[12px] inline-flex items-center gap-1 disabled:opacity-40"
            >
              <span>Next</span>
              <span className="material-symbols-outlined text-[15px]">arrow_forward</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
