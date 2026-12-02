import {
  INITIAL_ALERTS,
  INITIAL_INCIDENTS,
  INVESTIGATION_CASES,
} from '../data/mockSocData';
import {
  Alert,
  BackendConnectionState,
  DashboardMetrics,
  DataOrigin,
  Incident,
  SecurityEvent,
  SystemStatus,
  ThreatAnalysis,
  TimeRangeFilter,
} from '../types/soc';
import {
  computeDashboardMetrics,
  computeRelativeTime,
  formatDisplayTimestamp,
} from '../utils/socAnalytics';

export interface ApiResult<T> {
  data: T;
  dataOrigin: DataOrigin;
  connectionState: BackendConnectionState;
  statusCode?: number;
  totalCount?: number;
  error?: string;
}

let runtimeApiBaseUrlOverride: string | null = null;

export function getApiBaseUrl(): string {
  if (runtimeApiBaseUrlOverride !== null) {
    return runtimeApiBaseUrlOverride.replace(/\/+$/, '');
  }
  const envBase =
    typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_BASE_URL
      ? String(import.meta.env.VITE_API_BASE_URL)
      : '';
  return envBase.trim().replace(/\/+$/, '');
}

export function setRuntimeApiBaseUrl(url: string): void {
  runtimeApiBaseUrlOverride = url.trim();
}

function extractFastApiErrorMessage(payload: unknown, status: number, statusText: string): string {
  if (payload && typeof payload === 'object') {
    const obj = payload as Record<string, unknown>;
    if (obj.error && typeof obj.error === 'object') {
      const errObj = obj.error as Record<string, unknown>;
      const code = typeof errObj.code === 'string' ? errObj.code : `HTTP_${status}`;
      const msg = typeof errObj.message === 'string' ? errObj.message : statusText;
      return `${code}: ${msg}`;
    }
    if (typeof obj.detail === 'string') {
      return `HTTP ${status}: ${obj.detail}`;
    }
  }
  return `Backend responded with HTTP ${status} ${statusText}`;
}

async function fetchJsonWithTimeout<T>(
  path: string,
  options: RequestInit = {},
  timeoutMs = 2500
): Promise<
  | { ok: true; data: T; latencyMs: number; status: number; headers: Headers }
  | { ok: false; error: string; status?: number }
> {
  const baseUrl = getApiBaseUrl();
  if (!baseUrl) {
    return { ok: false, error: 'VITE_API_BASE_URL is not configured.' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = performance.now();

  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  try {
    const response = await fetch(`${baseUrl}${path}`, {
      ...options,
      signal: controller.signal,
      headers: {
        ...headers,
        ...(options.headers || {}),
      },
    });
    const latencyMs = Math.round(performance.now() - start);
    if (!response.ok) {
      let errorPayload: unknown = null;
      try {
        errorPayload = await response.json();
      } catch {
        // Non-JSON error body
      }
      return {
        ok: false,
        status: response.status,
        error: extractFastApiErrorMessage(errorPayload, response.status, response.statusText),
      };
    }
    const data = (await response.json()) as T;
    return { ok: true, data, latencyMs, status: response.status, headers: response.headers };
  } catch (err) {
    const message =
      err instanceof Error
        ? err.name === 'AbortError'
          ? 'Backend request timed out after 2.5s.'
          : err.message
        : 'Unable to reach FastAPI backend.';
    return { ok: false, error: message };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkHealth(): Promise<SystemStatus> {
  const baseUrl = getApiBaseUrl();
  const isoTimestamp = new Date().toISOString();
  const checkedAt = isoTimestamp.slice(11, 19) + ' UTC';

  if (!baseUrl) {
    return {
      service_name: 'TrailGuard FastAPI Backend',
      connection_status: 'disconnected',
      last_updated: isoTimestamp,
      connectionState: 'disconnected',
      apiBaseUrl: 'Not configured (Demo fallback active)',
      latencyMs: null,
      dataOrigin: 'sample',
      message:
        'FastAPI backend disconnected (VITE_API_BASE_URL not configured). Using labelled demo/sample data — not live security detections.',
      lastChecked: checkedAt,
      tools: [
        { name: 'FastAPI Core API', status: 'disconnected', detail: 'No VITE_API_BASE_URL set' },
        { name: 'SQLite Telemetry Store', status: 'unavailable', detail: 'Demo dataset active (not live)' },
        { name: 'AI Investigation Engine', status: 'unavailable', detail: 'Demo synthesis active' },
        { name: 'SOAR Execution Bridge', status: 'unavailable', detail: 'Dry-run proposals staged locally' },
      ],
    };
  }

  const res = await fetchJsonWithTimeout<{
    status?: string;
    database?: string;
    service_name?: string;
    connection_status?: BackendConnectionState;
    last_updated?: string;
    services?: Record<string, string>;
  }>('/health');

  if (!res.ok || res.data?.status === 'error') {
    const errDetail = res.ok ? 'Backend reported health error status' : res.error;
    return {
      service_name: 'TrailGuard FastAPI Backend',
      connection_status: 'disconnected',
      last_updated: isoTimestamp,
      connectionState: 'disconnected',
      apiBaseUrl: baseUrl,
      latencyMs: null,
      dataOrigin: 'sample',
      message: `FastAPI backend disconnected (${errDetail}). Using labelled demo/sample data — not live security detections.`,
      lastChecked: checkedAt,
      tools: [
        { name: 'FastAPI Core API', status: 'disconnected', detail: errDetail },
        { name: 'SQLite Telemetry Store', status: 'unavailable', detail: 'Demo dataset active (not live)' },
        { name: 'AI Investigation Engine', status: 'unavailable', detail: 'Demo synthesis active' },
        { name: 'SOAR Execution Bridge', status: 'unavailable', detail: 'Backend unreachable' },
      ],
    };
  }

  const serviceName = res.data?.service_name || 'TrailGuard API';
  const lastUpdated = res.data?.last_updated || isoTimestamp;
  const dbStatus = res.data?.database || 'connected';

  return {
    service_name: serviceName,
    connection_status: 'connected',
    last_updated: lastUpdated,
    database: dbStatus,
    connectionState: 'connected',
    apiBaseUrl: baseUrl,
    latencyMs: res.latencyMs,
    dataOrigin: 'backend',
    message: `Connected to ${serviceName} at ${baseUrl} (${res.latencyMs}ms · DB ${dbStatus}).`,
    lastChecked: checkedAt,
    tools: [
      { name: 'FastAPI Core API', status: 'connected', detail: `HTTP 200 · ${res.latencyMs}ms` },
      {
        name: 'SQLite Telemetry Store',
        status: dbStatus === 'connected' ? 'connected' : 'unavailable',
        detail: `Database: ${dbStatus} (/api/alerts, /api/metrics)`,
      },
      { name: 'AI Investigation Engine', status: 'unavailable', detail: 'Day 4 AI backend not active yet' },
      { name: 'SOAR Execution Bridge', status: 'unavailable', detail: 'Requires backend SOAR confirmation' },
    ],
  };
}

function normalizeSeverity(val: unknown): Alert['severity'] {
  const s = String(val ?? 'medium').trim().toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') {
    return s;
  }
  return 'medium';
}

function normalizeAlertStatus(val: unknown): Alert['status'] {
  const s = String(val ?? 'active').trim().toLowerCase();
  if (s === 'active' || s === 'open' || s === 'new') return 'active';
  if (s === 'triaged' || s === 'acknowledged' || s === 'investigating') return 'triaged';
  if (s === 'false_positive' || s === 'suppressed' || s === 'closed') return 'false_positive';
  if (s === 'proposal_staged' || s === 'staged') return 'proposal_staged';
  return 'active';
}

function normalizeIncidentStatus(val: unknown): Incident['status'] {
  const s = String(val ?? 'open').trim().toLowerCase();
  if (s === 'open' || s === 'investigating' || s === 'pending' || s === 'resolved') {
    return s;
  }
  return 'open';
}

export interface BackendAlertPayload
  extends Omit<Partial<Alert>, 'alert_id'>,
    Partial<SecurityEvent> {
  alert_id?: string | null;
  created_at?: string | null;
  is_simulated?: boolean | null;
}

export interface BackendIncidentPayload extends Partial<Incident> {
  created_at?: string | null;
  updated_at?: string | null;
}

export interface BackendMetricsPayload extends Omit<Partial<DashboardMetrics>, 'total_incidents'> {
  active_incidents?: number | null;
  resolved_incidents?: number | null;
  total_incidents?: number | null;
}

export function normalizeAlertFromApi(
  rawInput: BackendAlertPayload | null | undefined,
  index = 0
): Alert {
  const raw = rawInput && typeof rawInput === 'object' ? rawInput : {};
  const eventId =
    (typeof raw.event_id === 'string' && raw.event_id.trim()) ||
    (typeof raw.alert_id === 'string' && raw.alert_id.trim()) ||
    (typeof raw.id === 'string' && raw.id.trim()) ||
    `EVT-API-${index + 1}`;
  const alertId =
    typeof raw.alert_id === 'string' && raw.alert_id.trim() ? raw.alert_id.trim() : undefined;
  const severity = normalizeSeverity(raw.severity);
  const hasHost = typeof raw.host === 'string' && raw.host.trim().length > 0;
  const host = hasHost ? raw.host!.trim() : 'Unattributed host';
  const rawSourceTool =
    (typeof raw.source_tool === 'string' && raw.source_tool.trim()) ||
    (typeof raw.sourceTool === 'string' && raw.sourceTool.trim()) ||
    '';
  const hasSourceTool = rawSourceTool.length > 0;
  const sourceTool = hasSourceTool ? rawSourceTool : 'Unavailable';
  const eventType =
    (typeof raw.event_type === 'string' && raw.event_type.trim()) ||
    (typeof raw.title === 'string' && raw.title.trim()) ||
    'Security Alert';
  const rawTimestamp = raw.timestamp ?? raw.created_at;
  const timestamp = formatDisplayTimestamp(rawTimestamp);
  const relativeTime =
    typeof raw.relativeTime === 'string' && raw.relativeTime.trim()
      ? raw.relativeTime.trim()
      : computeRelativeTime(rawTimestamp);
  const description =
    (typeof raw.description === 'string' && raw.description.trim()) || 'No description provided';
  const providedRawReference =
    (typeof raw.raw_reference === 'string' && raw.raw_reference.trim()) ||
    (typeof raw.attributes?.ref === 'string' && raw.attributes.ref.trim()) ||
    '';
  const hasRawReference = providedRawReference.length > 0;
  const rawReference = hasRawReference ? providedRawReference : 'Unavailable';

  const isSimulated = Boolean(
    raw.isSimulated ?? raw.is_simulated ?? description.startsWith('SYNTHETIC SAMPLE ONLY')
  );
  const apiStatus =
    typeof raw.status === 'string' && raw.status.trim() ? raw.status.trim().toLowerCase() : undefined;
  const normalizedStatus = normalizeAlertStatus(raw.status);

  const sourceLower = sourceTool.toLowerCase();
  const inferredSourceKey =
    raw.sourceKey ||
    (sourceLower.includes('zeek')
      ? 'zeek'
      : sourceLower.includes('suricata')
        ? 'suricata'
        : sourceLower.includes('wazuh')
          ? 'wazuh'
          : sourceLower.includes('sysmon')
            ? 'sysmon'
            : sourceLower.includes('falco') ||
                sourceLower.includes('crowdstrike') ||
                sourceLower.includes('edr')
              ? 'edr'
              : sourceLower.includes('okta') || sourceLower.includes('iam')
                ? 'auth'
                : sourceLower.includes('auditd')
                  ? 'auditd'
                  : 'backend');

  const hasAnomalyScore =
    typeof raw.anomalyScore === 'number' && Number.isFinite(raw.anomalyScore);
  const anomalyScore = hasAnomalyScore
    ? Math.max(0, Math.min(100, Math.round(raw.anomalyScore as number)))
    : 0;

  return {
    id: alertId || raw.id || eventId,
    alert_id: alertId,
    event_id: eventId,
    timestamp,
    host,
    source_tool: sourceTool,
    event_type: eventType,
    severity,
    description,
    raw_reference: rawReference,
    relativeTime,
    streamSeq: raw.streamSeq || (alertId ? `#${alertId}` : `#API-${index + 1}`),
    title: (typeof raw.title === 'string' && raw.title.trim()) || eventType,
    tag:
      (typeof raw.tag === 'string' && raw.tag.trim()) ||
      (isSimulated ? 'SYNTHETIC SAMPLE' : alertId || 'BACKEND'),
    hostKey: raw.hostKey || (hasHost ? host.split('.')[0] || host : 'unattributed'),
    sourceTool,
    sourceKey: inferredSourceKey,
    sourceDetail:
      raw.sourceDetail ||
      (hasSourceTool ? `${sourceTool} · backend` : 'Not provided by /api/alerts'),
    anomalyScore,
    hasAnomalyScore,
    anomalyLabel:
      raw.anomalyLabel ||
      (hasAnomalyScore
        ? anomalyScore >= 85
          ? 'High Deviation'
          : anomalyScore >= 70
            ? 'Elevated'
            : 'Baseline'
        : 'Unscored (Rule-Based)'),
    tabCategory:
      raw.tabCategory ||
      (normalizedStatus === 'false_positive'
        ? 'suppressed'
        : severity === 'critical' || severity === 'high'
          ? 'review'
          : isSimulated
            ? 'simulation'
            : 'all'),
    status: normalizedStatus,
    apiStatus,
    hasHost,
    hasSourceTool,
    hasRawReference,
    isSimulated,
    dataOrigin: 'backend',
    attributes: raw.attributes || {
      ref: hasRawReference ? rawReference : 'Not provided by /api/alerts',
      originIp: 'Not provided by /api/alerts',
      userTarget: 'Not provided by /api/alerts',
      targetProcess: 'Not provided by /api/alerts',
      spawnedChild: 'Not provided by /api/alerts',
      sessionTty: 'Not provided by /api/alerts',
      geoLocation: 'Not provided by /api/alerts',
      sha256: 'Not provided by /api/alerts',
    },
    mitre: Array.isArray(raw.mitre) ? raw.mitre : [],
    rawPayload: raw.rawPayload || (raw as Record<string, unknown>),
  };
}

export function normalizeIncidentFromApi(
  rawInput: BackendIncidentPayload | null | undefined,
  index = 0
): Incident {
  const raw = rawInput && typeof rawInput === 'object' ? rawInput : {};
  const incidentId =
    (typeof raw.incident_id === 'string' && raw.incident_id.trim()) ||
    (typeof raw.id === 'string' && raw.id.trim()) ||
    `INC-API-${index + 1}`;
  const severity = normalizeSeverity(raw.severity);
  const status = normalizeIncidentStatus(raw.status);
  const rawTimestamp = raw.timestamp ?? raw.created_at ?? raw.updated_at ?? raw.openedAt;
  const timestamp = formatDisplayTimestamp(rawTimestamp);
  const relativeLabel = computeRelativeTime(rawTimestamp);
  const title =
    (typeof raw.title === 'string' && raw.title.trim()) || `${incidentId}: Security Incident`;
  const shortTitle =
    (typeof raw.shortTitle === 'string' && raw.shortTitle.trim()) ||
    title.replace(/^INC-[^:]+:\s*/i, '');
  const description =
    (typeof raw.description === 'string' && raw.description.trim()) ||
    (typeof raw.signalSummary === 'string' && raw.signalSummary.trim()) ||
    'Correlated incident ingested from FastAPI backend.';
  const primaryHost =
    (typeof raw.primaryHost === 'string' && raw.primaryHost.trim()) ||
    'Unattributed host';
  const priorityMap: Record<Alert['severity'], Incident['priority']> = {
    critical: 'CRITICAL P1',
    high: 'HIGH P2',
    medium: 'MEDIUM P3',
    low: 'LOW P4',
  };
  const statusLabelMap: Record<Incident['status'], string> = {
    open: 'OPEN',
    investigating: 'UNDER INVESTIGATION',
    pending: 'IN TRIAGE',
    resolved: 'RESOLVED',
  };

  return {
    id: raw.id || incidentId,
    incident_id: incidentId,
    title,
    shortTitle,
    priority: raw.priority || priorityMap[severity],
    severity,
    status,
    statusLabel: raw.statusLabel || statusLabelMap[status],
    timestamp,
    description,
    timeLabel: raw.timeLabel || relativeLabel,
    slaCountdown: raw.slaCountdown,
    primaryHost,
    tierBadge: raw.tierBadge,
    signalSummary: raw.signalSummary || description,
    assignee: raw.assignee || 'Unassigned',
    assigneeInitials: raw.assigneeInitials || '?',
    assigneeType: raw.assigneeType || 'unassigned',
    footerRight: raw.footerRight || 'FastAPI Synced',
    openedAt: raw.openedAt || timestamp,
    blastRadiusLabel: raw.blastRadiusLabel || `BLAST RADIUS: ${severity.toUpperCase()}`,
    tactics: Array.isArray(raw.tactics) && raw.tactics.length > 0 ? raw.tactics : ['Pending Triage'],
    vectors: Array.isArray(raw.vectors) ? raw.vectors : [],
    isSampleData: false,
    dataOrigin: 'backend',
    scope: raw.scope || {
      primaryTarget: primaryHost,
      primaryTargetSub: 'FastAPI Incident Target',
      sourceOrigin: 'FastAPI Correlation',
      sourceOriginSub: 'Backend Database',
      detectedTactic: 'Pending Classification',
      detectedTacticSub: shortTitle,
      aiConfidence: 'Unscored',
      aiEngine: 'TrailGuard FastAPI Backend',
    },
    timeline: Array.isArray(raw.timeline) ? raw.timeline : [],
    signals: Array.isArray(raw.signals) ? raw.signals : [],
    playbookName: raw.playbookName || 'Stage Triage Playbook Proposal',
    isolateTarget: raw.isolateTarget || `Stage ${primaryHost} Isolation`,
    recommendation:
      raw.recommendation ||
      'Review correlated backend telemetry events before staging containment actions.',
    linkedAlertId: raw.linkedAlertId || incidentId,
  };
}

export function normalizeMetricsFromApi(
  rawInput: BackendMetricsPayload | null | undefined,
  fallbackAlerts: Alert[],
  fallbackIncidents: Incident[],
  timeRange: TimeRangeFilter
): DashboardMetrics {
  const raw = rawInput && typeof rawInput === 'object' ? rawInput : {};
  const base = computeDashboardMetrics(fallbackAlerts, fallbackIncidents, timeRange, 'backend');

  const safeNum = (val: unknown): number | null =>
    typeof val === 'number' && Number.isFinite(val) && val >= 0 ? Math.round(val) : null;

  const critical =
    safeNum(raw.critical_alerts) ??
    safeNum(raw.severityCounts?.critical) ??
    base.critical_alerts;
  const high =
    safeNum(raw.high_alerts) ??
    safeNum(raw.severityCounts?.high) ??
    base.high_alerts;
  const medium =
    safeNum(raw.medium_alerts) ??
    safeNum(raw.severityCounts?.medium) ??
    base.medium_alerts;
  const low =
    safeNum(raw.low_alerts) ??
    safeNum(raw.severityCounts?.low) ??
    base.low_alerts;

  const totalAlerts =
    safeNum(raw.total_alerts) ??
    safeNum(raw.totalAlerts) ??
    critical + high + medium + low;
  const totalEvents =
    safeNum(raw.total_events) ??
    safeNum(raw.totalEvents) ??
    totalAlerts;

  const activeIncidents =
    safeNum(raw.active_incidents) ??
    safeNum(raw.activeIncidents) ??
    base.activeIncidents;
  const resolvedIncidents =
    safeNum(raw.resolved_incidents) ??
    safeNum(raw.resolvedIncidents) ??
    base.resolvedIncidents;
  const totalIncidents =
    safeNum(raw.total_incidents) ?? activeIncidents + resolvedIncidents;

  const severityCounts: Record<Alert['severity'], number> = {
    critical,
    high,
    medium,
    low,
  };

  const circumference = 301.59;
  const safeTotal = totalAlerts > 0 ? totalAlerts : 1;
  const order: Array<{ key: Alert['severity']; label: string }> = [
    { key: 'low', label: 'Low' },
    { key: 'medium', label: 'Medium' },
    { key: 'high', label: 'High' },
    { key: 'critical', label: 'Critical' },
  ];
  let cumulative = 0;
  const computedDonut = order.map((item) => {
    const count = severityCounts[item.key];
    const pctNum = (count / safeTotal) * 100;
    cumulative += count;
    const coveredFraction = totalAlerts > 0 ? cumulative / totalAlerts : 0;
    return {
      severity: item.key,
      label: item.label,
      count,
      pct: totalAlerts > 0 ? `${pctNum.toFixed(1)}%` : '0.0%',
      dashOffset: Number((circumference * (1 - coveredFraction)).toFixed(2)),
    };
  });

  return {
    ...base,
    ...raw,
    total_events: totalEvents,
    total_alerts: totalAlerts,
    critical_alerts: critical,
    high_alerts: high,
    medium_alerts: medium,
    low_alerts: low,
    totalEvents,
    totalAlerts,
    severityCounts,
    activeIncidents,
    resolvedIncidents,
    total_incidents: totalIncidents,
    meanTimeToTriage:
      typeof raw.meanTimeToTriage === 'string' && raw.meanTimeToTriage.trim()
        ? raw.meanTimeToTriage
        : activeIncidents > 0
          ? base.meanTimeToTriage
          : '0m 00s',
    donutSegments:
      Array.isArray(raw.donutSegments) && raw.donutSegments.length > 0
        ? raw.donutSegments
        : computedDonut,
    timelineSeries:
      Array.isArray(raw.timelineSeries) && raw.timelineSeries.length > 0
        ? raw.timelineSeries
        : base.timelineSeries,
    dataOrigin: 'backend',
    timeRange,
  };
}

function unwrapCollection<T>(payload: unknown, keys: string[]): T[] {
  if (Array.isArray(payload)) {
    return payload as T[];
  }
  if (payload && typeof payload === 'object') {
    const obj = payload as Record<string, unknown>;
    for (const k of keys) {
      if (Array.isArray(obj[k])) {
        return obj[k] as T[];
      }
    }
  }
  return [];
}

function deduplicateByKey<T>(items: T[], getKey: (item: T) => string): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const item of items) {
    const key = getKey(item);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

export async function fetchAlerts(options?: {
  limit?: number;
  offset?: number;
}): Promise<ApiResult<Alert[]>> {
  const params = new URLSearchParams();
  if (options?.limit !== undefined) {
    params.set('limit', String(options.limit));
  }
  if (options?.offset !== undefined) {
    params.set('offset', String(options.offset));
  }
  const query = params.toString();
  const path = query ? `/api/alerts?${query}` : '/api/alerts';
  const res = await fetchJsonWithTimeout<unknown>(path);
  if (!res.ok) {
    return {
      data: INITIAL_ALERTS,
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  const rows = unwrapCollection<BackendAlertPayload>(res.data, ['items', 'alerts', 'data']);
  const normalized = rows.map((a, idx) => normalizeAlertFromApi(a, idx));
  const uniqueAlerts = deduplicateByKey(normalized, (a) => a.event_id);
  const rawTotalHeader = res.headers.get('X-Total-Count');
  const parsedTotal = rawTotalHeader !== null ? Number(rawTotalHeader) : NaN;
  return {
    data: uniqueAlerts,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
    totalCount: Number.isFinite(parsedTotal) && parsedTotal >= 0 ? parsedTotal : uniqueAlerts.length,
  };
}

export async function fetchIncidents(): Promise<ApiResult<Incident[]>> {
  const res = await fetchJsonWithTimeout<unknown>('/api/incidents');
  if (!res.ok) {
    return {
      data: INITIAL_INCIDENTS,
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      error: res.error,
    };
  }
  const rows = unwrapCollection<BackendIncidentPayload>(res.data, ['items', 'incidents', 'data']);
  const normalized = rows.map((inc, idx) => normalizeIncidentFromApi(inc, idx));
  const uniqueIncidents = deduplicateByKey(normalized, (i) => i.incident_id);
  return {
    data: uniqueIncidents,
    dataOrigin: 'backend',
    connectionState: 'connected',
  };
}

export async function fetchMetrics(
  fallbackAlerts: Alert[],
  fallbackIncidents: Incident[],
  timeRange: TimeRangeFilter
): Promise<ApiResult<DashboardMetrics>> {
  const res = await fetchJsonWithTimeout<BackendMetricsPayload>(
    `/api/metrics?range=${timeRange}`
  );
  if (!res.ok) {
    return {
      data: computeDashboardMetrics(fallbackAlerts, fallbackIncidents, timeRange, 'sample'),
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      error: res.error,
    };
  }
  return {
    data: normalizeMetricsFromApi(res.data, fallbackAlerts, fallbackIncidents, timeRange),
    dataOrigin: 'backend',
    connectionState: 'connected',
  };
}

export async function ingestEvent(event: SecurityEvent): Promise<ApiResult<SecurityEvent>> {
  const res = await fetchJsonWithTimeout<SecurityEvent>('/api/events/ingest', {
    method: 'POST',
    body: JSON.stringify(event),
  });
  if (!res.ok) {
    return {
      data: event,
      dataOrigin: 'sample',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  if (res.status !== 201) {
    return {
      data: event,
      dataOrigin: 'sample',
      connectionState: 'connected',
      statusCode: res.status,
      error: `Expected HTTP 201 from /api/events/ingest, received HTTP ${res.status}.`,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export interface LiveIngestRefreshOutcome {
  ingested: boolean;
  statusCode?: number;
  ingestedEventId: string;
  alertGeneratedByBackend: boolean;
  alertsResult?: ApiResult<Alert[]>;
  metricsResult?: ApiResult<DashboardMetrics>;
  error?: string;
  refreshError?: string;
}

export async function ingestLiveEventAndRefresh(
  event: SecurityEvent,
  options: { currentIncidents: Incident[]; timeRange: TimeRangeFilter }
): Promise<LiveIngestRefreshOutcome> {
  const ingestRes = await ingestEvent(event);
  if (ingestRes.dataOrigin !== 'backend' || ingestRes.statusCode !== 201) {
    return {
      ingested: false,
      statusCode: ingestRes.statusCode,
      ingestedEventId: event.event_id,
      alertGeneratedByBackend: false,
      error:
        ingestRes.error ??
        `Event ingestion failed (expected HTTP 201, received ${ingestRes.statusCode ?? 'no response'}).`,
    };
  }

  const alertsRes = await fetchAlerts();
  const effectiveAlerts = alertsRes.dataOrigin === 'backend' ? alertsRes.data : [];
  const effectiveIncidents = options.currentIncidents.filter(
    (inc) => inc.dataOrigin === 'backend'
  );
  const metricsRes = await fetchMetrics(
    effectiveAlerts,
    effectiveIncidents,
    options.timeRange
  );

  const refreshErrors = [alertsRes.error, metricsRes.error].filter(
    (msg): msg is string => Boolean(msg)
  );
  const alertGeneratedByBackend =
    alertsRes.dataOrigin === 'backend' &&
    alertsRes.data.some((a) => a.event_id === event.event_id);

  return {
    ingested: true,
    statusCode: 201,
    ingestedEventId: event.event_id,
    alertGeneratedByBackend,
    alertsResult: alertsRes,
    metricsResult: metricsRes,
    refreshError: refreshErrors.length > 0 ? refreshErrors.join(' · ') : undefined,
  };
}

export async function analyzeEvent(
  eventId: string,
  fallbackAlert?: Alert
): Promise<ApiResult<ThreatAnalysis>> {
  const res = await fetchJsonWithTimeout<ThreatAnalysis>(
    `/api/events/${encodeURIComponent(eventId)}/analyze`,
    { method: 'POST' }
  );
  if (res.ok) {
    return {
      data: { ...res.data, dataOrigin: 'backend', isAiGenerated: true },
      dataOrigin: 'backend',
      connectionState: 'connected',
    };
  }

  const preset = INVESTIGATION_CASES[eventId];
  if (preset) {
    return {
      data: preset,
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      error: res.error,
    };
  }

  const a =
    fallbackAlert ??
    INITIAL_ALERTS.find((item) => item.event_id === eventId) ??
    INITIAL_ALERTS[0];
  const synthesized: ThreatAnalysis = {
    eventId: a.event_id,
    host: a.host,
    vpc: 'VPC-0994',
    severity: a.severity,
    triageStatus: 'UNCONFIRMED TRIAGE',
    triageStage: 'Triage Stage 1',
    deviationScore: a.anomalyScore,
    deviationSummary: `${a.anomalyLabel} — Statistical baseline deviation on ${a.host}`,
    hypothesisTitle: `Potential ${a.event_type} (${a.tag})`,
    confidenceWeight: (a.anomalyScore / 100).toFixed(2),
    correlatedSensors: a.source_tool,
    isAiGenerated: true,
    dataOrigin: 'sample',
    modelName: 'TrailGuard-SecLLM-v2.4 (Sample)',
    analysisConfidence: Math.min(97, Math.max(76, a.anomalyScore - 3)),
    generatedAgo: 'Just now',
    tokensUsed: 286,
    narrativeParagraphs: [
      `At ${a.timestamp} UTC, sensor ${a.source_tool} recorded ${a.event_type.toLowerCase()} originating from ${a.attributes.originIp} targeting ${a.attributes.userTarget}.`,
      `${a.description}. Observed process path (${a.attributes.spawnedChild}) produced an engine deviation score of ${a.anomalyScore}/100 (sample heuristic).`,
    ],
    playbookActions: [
      {
        icon: 'lock_reset',
        title: `Propose Host Quarantine: ${a.hostKey}`,
        detail: `Stage isolation proposal for ${a.host} (Requires backend SOAR)`,
        accent: 'primary',
      },
      {
        icon: 'key_off',
        title: `Propose Credential Review: ${a.attributes.userTarget}`,
        detail: `Stage review for session ${a.attributes.sessionTty}`,
        accent: 'secondary',
      },
    ],
    telemetryRows: [
      {
        eventId: a.event_id,
        timestamp: a.timestamp.split(' ')[1] || a.timestamp,
        host: a.hostKey,
        sourceTool: a.source_tool,
        severity:
          a.severity === 'critical'
            ? 'CRIT'
            : a.severity === 'high'
              ? 'HIGH'
              : a.severity === 'medium'
                ? 'MED'
                : 'LOW',
        rawRef: `${a.raw_reference} · ${a.attributes.targetProcess}`,
        highlight: true,
      },
    ],
    blastRadiusNodes: {
      originIp: a.attributes.originIp,
      originMeta: a.attributes.geoLocation,
      vector1Label: `${a.source_tool} Signal`,
      compromisedHost: a.host,
      compromisedMeta: a.event_type,
      vector2Label: 'Downstream Telemetry Probe',
      targetEndpoint: a.attributes.userTarget,
      targetStatus: 'Monitoring Active (No Auto-Block)',
    },
    mitrePhases: a.mitre.map((m, idx) => ({
      phase: `Phase 0${idx + 1}: ${m.tactic}`,
      code: m.id,
      title: m.technique,
      detail: m.detail,
      color: idx === 0 ? 'high' : 'critical',
    })),
  };

  return {
    data: synthesized,
    dataOrigin: 'sample',
    connectionState: 'disconnected',
    error: res.error,
  };
}
