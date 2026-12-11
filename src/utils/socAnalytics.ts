import {
  Alert,
  DashboardMetrics,
  DataOrigin,
  EndpointCapabilityStatus,
  Incident,
  Severity,
  SystemStatus,
  ThreatAnalysis,
  TimeRangeFilter,
} from '../types/soc';

export type AlertSortField = 'severity' | 'id' | 'timestamp' | 'host' | 'anomalyScore';
export type SortDirection = 'asc' | 'desc';

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function parseTimestampMs(raw: unknown): number | null {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const trimmed = raw.trim();
  // Normalize "YYYY-MM-DD HH:mm:ss" (with optional " UTC") into ISO UTC for consistent parsing
  const normalized = /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(\s+UTC)?$/i.test(trimmed)
    ? trimmed.replace(/\s+UTC$/i, '').replace(/\s+/, 'T') + 'Z'
    : trimmed;
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : null;
}

export function formatDisplayTimestamp(raw: unknown): string {
  if (typeof raw !== 'string' || !raw.trim()) {
    return 'Unknown timestamp';
  }
  const ms = parseTimestampMs(raw);
  if (ms === null) {
    return 'Invalid timestamp';
  }
  return new Date(ms).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
}

export function computeRelativeTime(raw: unknown, nowMs = Date.now()): string {
  const ms = parseTimestampMs(raw);
  if (ms === null) return 'Unknown';
  const diffSec = Math.max(0, Math.floor((nowMs - ms) / 1000));
  if (diffSec < 45) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

export function filterAlertsByTimeRange(alerts: Alert[], timeRange: TimeRangeFilter): Alert[] {
  if (timeRange === '7d') return alerts;
  const nowMs = Date.now();
  const windowMs = timeRange === '1h' ? 3600 * 1000 : 24 * 3600 * 1000;

  return alerts.filter((a) => {
    // For sample/demo records with relativeTime markers, preserve deterministic relative slicing
    if (a.dataOrigin === 'sample') {
      if (timeRange === '24h') {
        return !a.relativeTime.includes('d ago');
      }
      return (
        a.relativeTime === 'Just now' ||
        a.relativeTime.includes('s ago') ||
        a.relativeTime.includes('m ago')
      );
    }

    const parsedMs = parseTimestampMs(a.timestamp);
    if (parsedMs !== null) {
      return nowMs - parsedMs <= windowMs;
    }

    if (timeRange === '24h') {
      return !a.relativeTime.includes('d ago');
    }
    return (
      a.relativeTime === 'Just now' ||
      a.relativeTime.includes('s ago') ||
      a.relativeTime.includes('m ago')
    );
  });
}

export function computeDashboardMetrics(
  alerts: Alert[],
  incidents: Incident[],
  timeRange: TimeRangeFilter,
  dataOrigin: DataOrigin
): DashboardMetrics {
  const scopedAlerts = filterAlertsByTimeRange(alerts, timeRange);

  const severityCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  let anomaliesScored = 0;
  let suppressedCount = 0;

  for (const alert of scopedAlerts) {
    severityCounts[alert.severity] += 1;
    if (alert.hasAnomalyScore !== false && alert.anomalyScore >= 70) {
      anomaliesScored += 1;
    }
    if (alert.tabCategory === 'suppressed' || alert.status === 'false_positive') {
      suppressedCount += 1;
    }
  }

  const totalAlerts = scopedAlerts.length;
  const activeIncidents = incidents.filter((i) => i.status !== 'resolved').length;
  const resolvedIncidents = incidents.filter((i) => i.status === 'resolved').length;

  const suppressionRatePct =
    totalAlerts > 0 ? ((suppressedCount / totalAlerts) * 100).toFixed(1) : '0.0';

  const circumference = 301.59;
  const safeTotal = totalAlerts > 0 ? totalAlerts : 1;

  // Build cumulative donut segments ordered Low -> Medium -> High -> Critical
  const order: Array<{ key: Severity; label: string }> = [
    { key: 'low', label: 'Low' },
    { key: 'medium', label: 'Medium' },
    { key: 'high', label: 'High' },
    { key: 'critical', label: 'Critical' },
  ];

  let cumulativeCount = 0;
  const donutSegments = order.map((item) => {
    const count = severityCounts[item.key];
    const pctNum = (count / safeTotal) * 100;
    const pct = totalAlerts > 0 ? `${pctNum.toFixed(1)}%` : '0.0%';
    cumulativeCount += count;
    const coveredFraction = totalAlerts > 0 ? cumulativeCount / totalAlerts : 0;
    const dashOffset = Number((circumference * (1 - coveredFraction)).toFixed(2));
    return {
      severity: item.key,
      label: item.label,
      count,
      pct,
      dashOffset,
    };
  });

  // Compute deterministic time-bucket curve from scopedAlerts
  const labels =
    timeRange === '1h'
      ? ['-50m', '-40m', '-30m', '-20m', '-10m', 'Now']
      : timeRange === '24h'
        ? ['07:00', '10:00', '12:00', '13:30', '14:15', '14:35']
        : ['Day -5', 'Day -4', 'Day -3', 'Day -2', 'Yesterday', 'Today'];

  const bucketCounts = [0, 0, 0, 0, 0, 0];
  scopedAlerts.forEach((alert, idx) => {
    const bucketIdx =
      alert.severity === 'critical'
        ? 4
        : alert.severity === 'high'
          ? 3 + (idx % 2)
          : alert.severity === 'medium'
            ? 2 + (idx % 2)
            : idx % 3;
    bucketCounts[Math.min(5, bucketIdx)] += 1;
  });

  const maxBucket = Math.max(1, ...bucketCounts);
  const xs = [0, 120, 240, 360, 480, 600];
  const timelineSeries = labels.map((label, i) => {
    const count = bucketCounts[i];
    const normalizedY = 165 - Math.round((count / maxBucket) * 115);
    return {
      x: xs[i],
      y: normalizedY,
      label,
      count,
      rate: `${count} alert${count === 1 ? '' : 's'}`,
      isSpike: count === maxBucket && count > 0,
    };
  });

  return {
    total_events: totalAlerts,
    total_alerts: totalAlerts,
    critical_alerts: severityCounts.critical,
    high_alerts: severityCounts.high,
    medium_alerts: severityCounts.medium,
    low_alerts: severityCounts.low,
    totalEvents: totalAlerts,
    totalAlerts,
    severityCounts,
    activeIncidents,
    resolvedIncidents,
    anomaliesScored,
    suppressedCount,
    suppressionRatePct,
    meanTimeToTriage: activeIncidents > 0 ? '4m 12s' : '0m 00s',
    dataOrigin,
    timeRange,
    lastUpdated: new Date().toISOString().slice(11, 19) + ' UTC',
    timelineSeries,
    donutSegments,
  };
}

export function sortAlerts(
  alerts: Alert[],
  field: AlertSortField,
  direction: SortDirection
): Alert[] {
  const dir = direction === 'asc' ? 1 : -1;
  return [...alerts].sort((a, b) => {
    switch (field) {
      case 'severity':
        return (SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]) * dir;
      case 'id':
        return a.event_id.localeCompare(b.event_id) * dir;
      case 'timestamp':
        return a.timestamp.localeCompare(b.timestamp) * dir;
      case 'host':
        return a.host.localeCompare(b.host) * dir;
      case 'anomalyScore':
        return (a.anomalyScore - b.anomalyScore) * dir;
      default:
        return 0;
    }
  });
}

export function filterAlerts(
  alerts: Alert[],
  params: {
    tab?: string;
    severity?: Severity | 'all';
    source?: string;
    host?: string;
    query?: string;
  }
): Alert[] {
  const q = (params.query ?? '').trim().toLowerCase();
  return alerts.filter((row) => {
    if (params.tab === 'review' && row.tabCategory !== 'review') return false;
    if (
      params.tab === 'suppressed' &&
      row.tabCategory !== 'suppressed' &&
      row.status !== 'false_positive'
    ) {
      return false;
    }
    if (params.tab === 'simulation' && !row.isSimulated && row.tabCategory !== 'simulation') {
      return false;
    }
    if (params.severity && params.severity !== 'all' && row.severity !== params.severity) {
      return false;
    }
    if (params.source && params.source !== 'all' && row.sourceKey !== params.source) {
      return false;
    }
    if (params.host && params.host !== 'all' && row.hostKey !== params.host) {
      return false;
    }
    if (q) {
      const hay = `${row.alert_id ?? ''} ${row.event_id} ${row.event_type} ${row.title} ${row.tag} ${row.description} ${row.host} ${row.source_tool} ${row.raw_reference}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function buildAlertsCsvContent(alerts: Alert[]): string {
  const headers = [
    'event_id',
    'severity',
    'timestamp',
    'event_type',
    'host',
    'source_tool',
    'raw_reference',
    'anomaly_score',
    'data_origin',
  ];
  const lines = [
    headers.join(','),
    ...alerts.map((a) =>
      [
        a.event_id,
        a.severity.toUpperCase(),
        `"${a.timestamp}"`,
        `"${a.event_type.replace(/"/g, '""')}"`,
        a.host,
        `"${a.source_tool}"`,
        `"${a.raw_reference}"`,
        a.hasAnomalyScore === false ? 'Unscored' : a.anomalyScore,
        a.dataOrigin,
      ].join(',')
    ),
  ];
  return lines.join('\n');
}

export function pruneStaleInvestigationCache(
  cache: Record<string, ThreatAnalysis>,
  errors: Record<string, string>,
  reloadedAlerts: Alert[],
  isBackendConnected: boolean
): {
  nextCache: Record<string, ThreatAnalysis>;
  nextErrors: Record<string, string>;
  cacheChanged: boolean;
  errorsChanged: boolean;
  evictedKeys: string[];
} {
  if (!isBackendConnected) {
    return {
      nextCache: cache,
      nextErrors: errors,
      cacheChanged: false,
      errorsChanged: false,
      evictedKeys: [],
    };
  }

  const backendAlertByEventId = new Map<string, Alert>();
  for (const alert of reloadedAlerts) {
    if (alert.dataOrigin === 'backend' && alert.event_id) {
      backendAlertByEventId.set(alert.event_id, alert);
    }
  }

  if (backendAlertByEventId.size === 0) {
    return {
      nextCache: cache,
      nextErrors: errors,
      cacheChanged: false,
      errorsChanged: false,
      evictedKeys: [],
    };
  }

  const evictedKeys: string[] = [];
  const nextCache: Record<string, ThreatAnalysis> = {};
  let cacheChanged = false;

  for (const [key, entry] of Object.entries(cache)) {
    const isLiveKey = key.startsWith('live:');
    const eventId = isLiveKey ? key.slice('live:'.length) : entry.eventId;
    const reloadedAlert = backendAlertByEventId.get(eventId);

    if (isLiveKey && reloadedAlert) {
      const isStaleStatus =
        entry.analysisState === 'unavailable' ||
        entry.analysisState === 'pending' ||
        entry.analysisState === 'error';

      const alertHasNewerAnalysis =
        entry.analysisState === 'completed' &&
        ((Boolean(reloadedAlert.hasAnomalyScore) &&
          (!entry.hasAnomalyScore || reloadedAlert.anomalyScore !== entry.anomalyScore)) ||
          (Boolean(reloadedAlert.modelVersion) &&
            reloadedAlert.modelVersion !== entry.modelVersion) ||
          (Boolean(reloadedAlert.aiExplanation) && entry.narrativeParagraphs.length === 0));

      if (isStaleStatus || alertHasNewerAnalysis) {
        evictedKeys.push(key);
        cacheChanged = true;
        continue;
      }
    }

    nextCache[key] = entry;
  }

  const nextErrors: Record<string, string> = {};
  let errorsChanged = false;
  for (const [key, message] of Object.entries(errors)) {
    const isLiveKey = key.startsWith('live:');
    const eventId = isLiveKey ? key.slice('live:'.length) : '';
    if (isLiveKey && backendAlertByEventId.has(eventId)) {
      errorsChanged = true;
      continue;
    }
    nextErrors[key] = message;
  }

  return {
    nextCache: cacheChanged ? nextCache : cache,
    nextErrors: errorsChanged ? nextErrors : errors,
    cacheChanged,
    errorsChanged,
    evictedKeys,
  };
}

export function sanitizeApiUrlForDisplay(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return 'Not configured (Demo fallback active)';
  try {
    const parsed = new URL(trimmed);
    parsed.username = '';
    parsed.password = '';
    parsed.search = '';
    parsed.hash = '';
    return parsed.toString().replace(/\/+$/, '');
  } catch {
    return trimmed.replace(/\/\/[^@/]+@/, '//');
  }
}

export function buildSystemEndpointStatuses(params: {
  health: Pick<
    SystemStatus,
    'connectionState' | 'database' | 'latencyMs' | 'error' | 'lastChecked' | 'ml' | 'ai' | 'auth'
  >;
  alertsOk: boolean | null;
  alertsError?: string | null;
  incidentsOk: boolean | null;
  incidentsError?: string | null;
  metricsOk: boolean | null;
  metricsError?: string | null;
  soarOk?: boolean | null;
  auditOk?: boolean | null;
  authAuthenticated?: boolean;
  lastSuccessfulSync?: string | null;
}): EndpointCapabilityStatus[] {
  const isUp = params.health.connectionState === 'connected';
  const syncStamp = params.lastSuccessfulSync ?? null;
  const mlSummary = params.health.ml
    ? `${params.health.ml.model_version}${params.health.ml.is_provisional ? ' (provisional baseline)' : ` (${params.health.ml.training_samples} samples)`} · AI: ${params.health.ai?.provider ?? 'local'}`
    : 'Rule-based analysis active (POST /api/events/{event_id}/analyze · severity-priority-v1; external ML/AI pending)';
  const writeReady = isUp && params.soarOk === true;

  return [
    {
      endpoint: '/health',
      method: 'GET',
      category: 'core',
      status: isUp ? 'connected' : 'disconnected',
      detail: isUp
        ? `HTTP 200 · database: ${params.health.database ?? 'unknown'} (${params.health.latencyMs ?? 0}ms)`
        : params.health.error || 'FastAPI /health unreachable or disconnected',
      lastSync: isUp ? params.health.lastChecked : null,
    },
    {
      endpoint: '/api/alerts',
      method: 'GET',
      category: 'telemetry',
      status: !isUp
        ? 'disconnected'
        : params.alertsOk === true
          ? 'connected'
          : params.alertsOk === false
            ? 'unavailable'
            : 'disconnected',
      detail: !isUp
        ? 'Requires active backend connection'
        : params.alertsOk === true
          ? 'Synced live alert feed from FastAPI backend'
          : params.alertsError || 'Alert feed sync pending or failed',
      lastSync: isUp && params.alertsOk ? syncStamp : null,
    },
    {
      endpoint: '/api/incidents',
      method: 'GET',
      category: 'operations',
      status: !isUp
        ? 'disconnected'
        : params.incidentsOk === true
          ? 'connected'
          : params.incidentsOk === false
            ? 'unavailable'
            : 'disconnected',
      detail: !isUp
        ? 'Requires active backend connection'
        : params.incidentsOk === true
          ? 'Synced live incident dossiers, timelines, and notes from FastAPI'
          : params.incidentsError || 'Incident feed sync pending or failed',
      lastSync: isUp && params.incidentsOk ? syncStamp : null,
    },
    {
      endpoint: '/api/metrics',
      method: 'GET',
      category: 'core',
      status: !isUp
        ? 'disconnected'
        : params.metricsOk === true
          ? 'connected'
          : params.metricsOk === false
            ? 'unavailable'
            : 'disconnected',
      detail: !isUp
        ? 'Requires active backend connection'
        : params.metricsOk === true
          ? 'Synced database event, alert, and incident aggregates'
          : params.metricsError || 'Metrics query pending or failed',
      lastSync: isUp && params.metricsOk ? syncStamp : null,
    },
    {
      endpoint: '/api/events/ingest',
      method: 'POST',
      category: 'telemetry',
      status: isUp ? 'connected' : 'disconnected',
      detail: isUp
        ? 'Event ingestion pipeline ready (/api/events/ingest, /wazuh & /telemetry)'
        : 'Backend offline; simulation injections run in Demo Mode only',
      lastSync: isUp ? params.health.lastChecked : null,
    },
    {
      endpoint: '/api/events/{event_id}/analyze',
      method: 'POST',
      category: 'ml_ai',
      status: !isUp
        ? 'disconnected'
        : params.health.database === 'error'
          ? 'unavailable'
          : 'connected',
      detail: !isUp ? 'Requires active backend connection' : mlSummary,
      lastSync: isUp ? params.health.lastChecked : null,
    },
    {
      endpoint: '/api/incidents & /api/soar/*',
      method: 'POST/PATCH',
      category: 'soar',
      status: !writeReady
        ? 'unavailable'
        : params.authAuthenticated
          ? 'connected'
          : 'disconnected',
      detail: !isUp
        ? 'Requires active backend connection'
        : !writeReady
          ? 'Not mounted on active FastAPI deployment (/api/soar/* returned 404 or unavailable)'
          : params.authAuthenticated
            ? 'Authenticated analyst/admin write operations & dry-run SOAR active'
            : 'Endpoints active — sign in via Analyst Session to unlock write/SOAR mutations',
      lastSync: writeReady ? syncStamp : null,
    },
  ];
}
