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

function extractFastApiError(
  payload: unknown,
  status: number,
  statusText: string
): { code: string; message: string } {
  if (payload && typeof payload === 'object') {
    const obj = payload as Record<string, unknown>;
    if (obj.error && typeof obj.error === 'object') {
      const errObj = obj.error as Record<string, unknown>;
      const code = typeof errObj.code === 'string' ? errObj.code : `HTTP_${status}`;
      const msg = typeof errObj.message === 'string' ? errObj.message : statusText;
      return { code, message: `${code}: ${msg}` };
    }
    if (typeof obj.detail === 'string') {
      return { code: `HTTP_${status}`, message: `HTTP ${status}: ${obj.detail}` };
    }
  }
  return {
    code: `HTTP_${status}`,
    message: `Backend responded with HTTP ${status} ${statusText}`,
  };
}

async function fetchJsonWithTimeout<T>(
  path: string,
  options: RequestInit = {},
  timeoutMs = 2500
): Promise<
  | { ok: true; data: T; latencyMs: number; status: number; headers: Headers }
  | { ok: false; error: string; errorCode?: string; status?: number }
> {
  const baseUrl = getApiBaseUrl();
  if (!baseUrl) {
    return {
      ok: false,
      errorCode: 'NO_API_BASE_URL',
      error: 'VITE_API_BASE_URL is not configured.',
    };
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
      const parsed = extractFastApiError(errorPayload, response.status, response.statusText);
      return {
        ok: false,
        status: response.status,
        errorCode: parsed.code,
        error: parsed.message,
      };
    }
    const data = (await response.json()) as T;
    return { ok: true, data, latencyMs, status: response.status, headers: response.headers };
  } catch (err) {
    const isAbort = err instanceof Error && err.name === 'AbortError';
    const message =
      err instanceof Error
        ? isAbort
          ? 'Backend request timed out after 2.5s.'
          : err.message
        : 'Unable to reach FastAPI backend.';
    return { ok: false, errorCode: isAbort ? 'TIMEOUT' : 'NETWORK_ERROR', error: message };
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
  extends Omit<Partial<Alert>, 'alert_id' | 'modelVersion' | 'investigationStatus' | 'aiExplanation' | 'recommendedSteps'>,
    Partial<SecurityEvent> {
  alert_id?: string | null;
  created_at?: string | null;
  is_simulated?: boolean | null;
  anomaly_score?: number | null;
  model_version?: string | null;
  modelVersion?: string | null;
  investigation_status?: string | null;
  investigationStatus?: string | null;
  ai_explanation?: string | null;
  aiExplanation?: string | null;
  recommended_steps?: string[] | null;
  recommended_actions?: string[] | null;
  recommendedSteps?: string[] | null;
}

function parseMlAnomalyScore(val: unknown): { hasScore: boolean; score: number | null } {
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
    return { hasScore: false, score: null };
  }
  const normalized =
    val > 0 && val < 1 && !Number.isInteger(val)
      ? Math.round(val * 100)
      : Math.max(0, Math.min(100, Math.round(val)));
  return { hasScore: true, score: normalized };
}

function parseRecommendedStrings(rawList: unknown): string[] | null {
  if (!Array.isArray(rawList)) return null;
  const cleaned = rawList
    .map((item) => {
      if (typeof item === 'string') return item.trim();
      if (item && typeof item === 'object') {
        const obj = item as Record<string, unknown>;
        const title = typeof obj.title === 'string' ? obj.title.trim() : '';
        const detail = typeof obj.detail === 'string' ? obj.detail.trim() : '';
        if (title && detail) return `${title}: ${detail}`;
        return title || detail;
      }
      return '';
    })
    .filter((s) => s.length > 0);
  return cleaned.length > 0 ? cleaned : null;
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

  const parsedScore = parseMlAnomalyScore(raw.anomaly_score ?? raw.anomalyScore);
  const hasAnomalyScore = parsedScore.hasScore;
  const anomalyScore = parsedScore.score ?? 0;

  const modelVersion =
    (typeof raw.model_version === 'string' && raw.model_version.trim()) ||
    (typeof raw.modelVersion === 'string' && raw.modelVersion.trim()) ||
    null;
  const investigationStatus =
    (typeof raw.investigation_status === 'string' && raw.investigation_status.trim()) ||
    (typeof raw.investigationStatus === 'string' && raw.investigationStatus.trim()) ||
    null;
  const aiExplanation =
    (typeof raw.ai_explanation === 'string' && raw.ai_explanation.trim()) ||
    (typeof raw.aiExplanation === 'string' && raw.aiExplanation.trim()) ||
    null;
  const recommendedSteps = parseRecommendedStrings(
    raw.recommended_steps ?? raw.recommended_actions ?? raw.recommendedSteps
  );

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
          ? 'ML High Deviation'
          : anomalyScore >= 70
            ? 'ML Elevated Deviation'
            : 'ML Baseline Deviation'
        : 'Unavailable (Not scored by backend)'),
    modelVersion,
    investigationStatus,
    aiExplanation,
    recommendedSteps,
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

export interface BackendThreatAnalysisPayload extends Partial<ThreatAnalysis> {
  event_id?: string | null;
  alert_id?: string | null;
  created_at?: string | null;
  source_tool?: string | null;
  event_type?: string | null;
  title?: string | null;
  raw_reference?: string | null;
  anomaly_score?: number | null;
  ml_score_label?: string | null;
  model_version?: string | null;
  model_name?: string | null;
  investigation_status?: string | null;
  analysis_state?: ThreatAnalysis['analysisState'] | null;
  status?: string | null;
  ai_explanation?: string | string[] | null;
  aiExplanation?: string | string[] | null;
  explanation?: string | string[] | null;
  summary?: string | string[] | null;
  is_ai_generated?: boolean | null;
  recommended_next_steps?: Array<string | { title?: string; detail?: string }> | null;
  recommended_steps?: Array<string | { title?: string; detail?: string }> | null;
  recommended_actions?: Array<string | { title?: string; detail?: string }> | null;
  analysis_confidence?: number | null;
  tokens_used?: number | null;
  evidence?: Array<Record<string, unknown>> | null;
}

function parseNarrativeParagraphs(
  ...candidates: Array<string | string[] | null | undefined>
): string[] {
  for (const cand of candidates) {
    if (Array.isArray(cand)) {
      const cleaned = cand.map((s) => String(s ?? '').trim()).filter((s) => s.length > 0);
      if (cleaned.length > 0) return cleaned;
    } else if (typeof cand === 'string' && cand.trim().length > 0) {
      const parts = cand
        .split(/\n+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      if (parts.length > 0) return parts;
    }
  }
  return [];
}

function toShortSeverity(sev: Alert['severity']): 'CRIT' | 'HIGH' | 'MED' | 'LOW' {
  if (sev === 'critical') return 'CRIT';
  if (sev === 'high') return 'HIGH';
  if (sev === 'medium') return 'MED';
  return 'LOW';
}

export function normalizeThreatAnalysisFromApi(
  rawInput: BackendThreatAnalysisPayload | null | undefined,
  fallbackAlert?: Alert
): ThreatAnalysis {
  const raw = rawInput && typeof rawInput === 'object' ? rawInput : {};
  const eventId =
    (typeof raw.event_id === 'string' && raw.event_id.trim()) ||
    (typeof raw.eventId === 'string' && raw.eventId.trim()) ||
    fallbackAlert?.event_id ||
    'Unavailable';
  const alertId =
    (typeof raw.alert_id === 'string' && raw.alert_id.trim()) ||
    (typeof raw.alertId === 'string' && raw.alertId.trim()) ||
    fallbackAlert?.alert_id ||
    null;

  const rawTs = raw.timestamp ?? raw.created_at;
  const timestamp =
    rawTs !== undefined && rawTs !== null
      ? formatDisplayTimestamp(rawTs)
      : fallbackAlert?.timestamp ?? null;
  const host =
    (typeof raw.host === 'string' && raw.host.trim()) ||
    fallbackAlert?.host ||
    'Unattributed host';
  const sourceTool =
    (typeof raw.source_tool === 'string' && raw.source_tool.trim()) ||
    (typeof raw.sourceTool === 'string' && raw.sourceTool.trim()) ||
    fallbackAlert?.source_tool ||
    'Unavailable';
  const eventType =
    (typeof raw.event_type === 'string' && raw.event_type.trim()) ||
    (typeof raw.eventType === 'string' && raw.eventType.trim()) ||
    (typeof raw.title === 'string' && raw.title.trim()) ||
    fallbackAlert?.event_type ||
    'Security Alert';
  const description =
    (typeof raw.description === 'string' && raw.description.trim()) ||
    fallbackAlert?.description ||
    'No description provided';
  const rawReference =
    (typeof raw.raw_reference === 'string' && raw.raw_reference.trim()) ||
    (typeof raw.rawReference === 'string' && raw.rawReference.trim()) ||
    fallbackAlert?.raw_reference ||
    'Unavailable';
  const severity = normalizeSeverity(raw.severity ?? fallbackAlert?.severity);

  const parsedBackendScore = parseMlAnomalyScore(
    raw.anomaly_score ?? raw.anomalyScore ?? raw.deviationScore
  );
  const hasAnomalyScore = parsedBackendScore.hasScore
    ? true
    : Boolean(fallbackAlert?.hasAnomalyScore);
  const anomalyScore = parsedBackendScore.hasScore
    ? parsedBackendScore.score
    : fallbackAlert?.hasAnomalyScore
      ? fallbackAlert.anomalyScore
      : null;

  const modelVersion =
    (typeof raw.model_version === 'string' && raw.model_version.trim()) ||
    (typeof raw.modelVersion === 'string' && raw.modelVersion.trim()) ||
    (typeof raw.model_name === 'string' && raw.model_name.trim()) ||
    (typeof raw.modelName === 'string' && raw.modelName.trim()) ||
    fallbackAlert?.modelVersion ||
    null;

  const rawInvestigationStatus =
    (typeof raw.investigation_status === 'string' && raw.investigation_status.trim()) ||
    (typeof raw.investigationStatus === 'string' && raw.investigationStatus.trim()) ||
    (typeof raw.status === 'string' && raw.status.trim()) ||
    fallbackAlert?.investigationStatus ||
    null;

  const narrativeParagraphs = parseNarrativeParagraphs(
    raw.narrativeParagraphs,
    raw.ai_explanation,
    raw.aiExplanation,
    raw.explanation,
    raw.summary,
    fallbackAlert?.aiExplanation
  );

  const recommendedSteps =
    parseRecommendedStrings(
      raw.recommended_next_steps ??
        raw.recommended_steps ??
        raw.recommended_actions ??
        raw.recommendedSteps ??
        raw.playbookActions
    ) ??
    fallbackAlert?.recommendedSteps ??
    null;

  const playbookActions: ThreatAnalysis['playbookActions'] = Array.isArray(raw.playbookActions)
    ? raw.playbookActions
    : (recommendedSteps ?? []).map((step, idx) => ({
        icon: idx % 2 === 0 ? 'task_alt' : 'shield',
        title: step,
        detail: 'Recommended by backend investigation',
        accent: idx % 2 === 0 ? 'primary' : 'secondary',
      }));

  const statusLower = (rawInvestigationStatus ?? '').toLowerCase();
  const explicitState = raw.analysis_state ?? raw.analysisState;
  const analysisState: ThreatAnalysis['analysisState'] =
    explicitState === 'completed' ||
    explicitState === 'pending' ||
    explicitState === 'unavailable' ||
    explicitState === 'error'
      ? explicitState
      : statusLower === 'pending' ||
          statusLower === 'in_progress' ||
          statusLower === 'queued'
        ? 'pending'
        : statusLower === 'unavailable' ||
            statusLower === 'disabled' ||
            statusLower === 'not_configured'
          ? 'unavailable'
          : statusLower === 'error' || statusLower === 'failed'
            ? 'error'
            : narrativeParagraphs.length === 0 && !hasAnomalyScore
              ? 'unavailable'
              : 'completed';

  const normalizedInvestigationStatus =
    rawInvestigationStatus ||
    (analysisState === 'completed'
      ? 'COMPLETED'
      : analysisState === 'pending'
        ? 'PENDING BACKEND ANALYSIS'
        : analysisState === 'error'
          ? 'ANALYSIS ERROR'
          : 'UNAVAILABLE');

  const rawTelemetry = Array.isArray(raw.telemetryRows)
    ? raw.telemetryRows
    : Array.isArray(raw.evidence)
      ? raw.evidence.map((ev, idx) => ({
          eventId: String(ev.event_id ?? ev.eventId ?? `${eventId}-${idx + 1}`),
          timestamp: formatDisplayTimestamp(ev.timestamp ?? rawTs),
          host: String(ev.host ?? host),
          sourceTool: String(ev.source_tool ?? ev.sourceTool ?? sourceTool),
          severity: toShortSeverity(normalizeSeverity(ev.severity ?? severity)),
          rawRef: String(ev.raw_reference ?? ev.rawRef ?? rawReference),
          highlight: idx === 0,
        }))
      : [
          {
            eventId,
            timestamp: timestamp || 'Unavailable',
            host,
            sourceTool,
            severity: toShortSeverity(severity),
            rawRef: rawReference,
            highlight: true,
          },
        ];

  const rawConfidence = raw.analysis_confidence ?? raw.analysisConfidence;
  const analysisConfidence =
    typeof rawConfidence === 'number' && Number.isFinite(rawConfidence)
      ? Math.max(0, Math.min(100, Math.round(rawConfidence)))
      : null;

  const rawTokens = raw.tokens_used ?? raw.tokensUsed;
  const tokensUsed =
    typeof rawTokens === 'number' && Number.isFinite(rawTokens) ? Math.round(rawTokens) : null;

  return {
    eventId,
    alertId,
    timestamp,
    host,
    sourceTool,
    eventType,
    description,
    rawReference,
    vpc: (typeof raw.vpc === 'string' && raw.vpc.trim()) || 'Unavailable',
    severity,
    triageStatus: raw.triageStatus ?? 'UNCONFIRMED TRIAGE',
    triageStage:
      raw.triageStage ??
      (analysisState === 'completed'
        ? 'ML/AI Analyzed (Unconfirmed)'
        : 'Pending Backend Analysis'),
    investigationStatus: normalizedInvestigationStatus,
    analysisState,
    hasAnomalyScore,
    anomalyScore,
    mlScoreLabel:
      (typeof raw.ml_score_label === 'string' && raw.ml_score_label.trim()) ||
      (typeof raw.mlScoreLabel === 'string' && raw.mlScoreLabel.trim()) ||
      (hasAnomalyScore
        ? 'ML-Derived Anomaly Score (Not a confirmed cyberattack)'
        : 'Unavailable (Not scored by backend ML model)'),
    deviationScore: anomalyScore ?? 0,
    deviationSummary:
      (typeof raw.deviationSummary === 'string' && raw.deviationSummary.trim()) ||
      (hasAnomalyScore && anomalyScore !== null
        ? `ML-derived statistical deviation (${anomalyScore}/100) — does not confirm an attack on its own`
        : 'No ML anomaly score returned by backend'),
    hypothesisTitle:
      (typeof raw.hypothesisTitle === 'string' && raw.hypothesisTitle.trim()) || eventType,
    confidenceWeight:
      (typeof raw.confidenceWeight === 'string' && raw.confidenceWeight.trim()) ||
      (analysisConfidence !== null ? (analysisConfidence / 100).toFixed(2) : 'Unavailable'),
    correlatedSensors:
      (typeof raw.correlatedSensors === 'string' && raw.correlatedSensors.trim()) || sourceTool,
    isAiGenerated: Boolean(raw.is_ai_generated ?? raw.isAiGenerated ?? narrativeParagraphs.length > 0),
    dataOrigin: 'backend',
    modelName: modelVersion ?? 'Unavailable',
    modelVersion,
    analysisConfidence,
    generatedAgo:
      (typeof raw.generatedAgo === 'string' && raw.generatedAgo.trim()) ||
      (analysisState === 'completed' ? 'Backend response' : 'Not generated'),
    tokensUsed,
    narrativeParagraphs,
    recommendedSteps,
    playbookActions,
    telemetryRows: rawTelemetry,
    blastRadiusNodes: raw.blastRadiusNodes ?? null,
    mitrePhases: Array.isArray(raw.mitrePhases) ? raw.mitrePhases : [],
  };
}

function buildUnavailableBackendDossier(
  eventId: string,
  fallbackAlert: Alert | undefined,
  errInfo: { status?: number; errorCode?: string; error: string }
): ThreatAnalysis {
  const status = errInfo.status;
  const codeLower = (errInfo.errorCode ?? '').toLowerCase();
  const msgLower = errInfo.error.toLowerCase();

  const isMissingCredentials =
    status === 503 ||
    codeLower.includes('credential') ||
    codeLower.includes('api_key') ||
    codeLower.includes('ai_unavailable') ||
    msgLower.includes('credential') ||
    msgLower.includes('api key');
  const isUnimplemented = status === 404 || status === 501;

  const analysisState: ThreatAnalysis['analysisState'] =
    isMissingCredentials || isUnimplemented ? 'unavailable' : 'error';

  const investigationStatus = isMissingCredentials
    ? 'UNAVAILABLE · MISSING AI CREDENTIALS'
    : isUnimplemented
      ? 'UNAVAILABLE · ENDPOINT NOT IMPLEMENTED'
      : 'ERROR · ANALYSIS FAILED';

  const host = fallbackAlert?.host ?? 'Unattributed host';
  const sourceTool = fallbackAlert?.source_tool ?? 'Unavailable';
  const eventType = fallbackAlert?.event_type ?? 'Security Event';
  const description = fallbackAlert?.description ?? 'No description provided by backend';
  const rawReference = fallbackAlert?.raw_reference ?? 'Unavailable';
  const timestamp = fallbackAlert?.timestamp ?? null;
  const severity = fallbackAlert?.severity ?? 'medium';

  const hasAnomalyScore = Boolean(fallbackAlert?.hasAnomalyScore);
  const anomalyScore = hasAnomalyScore ? (fallbackAlert?.anomalyScore ?? null) : null;
  const modelVersion = fallbackAlert?.modelVersion ?? null;
  const narrativeParagraphs = fallbackAlert?.aiExplanation ? [fallbackAlert.aiExplanation] : [];
  const recommendedSteps = fallbackAlert?.recommendedSteps ?? null;

  return {
    eventId,
    alertId: fallbackAlert?.alert_id ?? null,
    timestamp,
    host,
    sourceTool,
    eventType,
    description,
    rawReference,
    vpc: 'Unavailable',
    severity,
    triageStatus: 'UNCONFIRMED TRIAGE',
    triageStage:
      analysisState === 'unavailable'
        ? 'Backend ML/AI Unavailable'
        : 'Backend Analysis Error',
    investigationStatus,
    analysisState,
    hasAnomalyScore,
    anomalyScore,
    mlScoreLabel: hasAnomalyScore
      ? 'ML-Derived Anomaly Score (Not a confirmed cyberattack)'
      : 'Unavailable (Not scored by backend ML model)',
    deviationScore: anomalyScore ?? 0,
    deviationSummary: hasAnomalyScore
      ? `ML-derived deviation (${anomalyScore}/100) from alert telemetry`
      : 'ML anomaly score unavailable — backend scoring service not active',
    hypothesisTitle: eventType,
    confidenceWeight: 'Unavailable',
    correlatedSensors: sourceTool,
    isAiGenerated: narrativeParagraphs.length > 0,
    dataOrigin: 'backend',
    modelName: modelVersion ?? 'Unavailable',
    modelVersion,
    analysisConfidence: null,
    generatedAgo: 'Not generated',
    tokensUsed: null,
    narrativeParagraphs,
    recommendedSteps,
    playbookActions: [],
    telemetryRows: [
      {
        eventId,
        timestamp: timestamp ?? 'Unavailable',
        host,
        sourceTool,
        severity: toShortSeverity(severity),
        rawRef: rawReference,
        highlight: true,
      },
    ],
    blastRadiusNodes: null,
    mitrePhases: [],
    statusCode: status,
    errorCode: errInfo.errorCode,
    errorMessage: errInfo.error,
  };
}

function hydrateDemoDossier(
  preset: ThreatAnalysis,
  matchingAlert?: Alert
): ThreatAnalysis {
  return {
    ...preset,
    alertId: matchingAlert?.alert_id ?? null,
    timestamp: matchingAlert?.timestamp ?? preset.telemetryRows[0]?.timestamp ?? 'Demo Timestamp',
    sourceTool: matchingAlert?.source_tool ?? preset.correlatedSensors,
    eventType: matchingAlert?.event_type ?? preset.hypothesisTitle,
    description: matchingAlert?.description ?? preset.narrativeParagraphs[0] ?? 'Demo security telemetry',
    rawReference: matchingAlert?.raw_reference ?? preset.telemetryRows[0]?.rawRef ?? 'sample:demo_ref',
    hasAnomalyScore: true,
    anomalyScore: preset.deviationScore,
    mlScoreLabel: 'Demo ML Deviation Sample (Not live telemetry)',
    modelVersion: preset.modelName,
    investigationStatus: preset.triageStatus,
    analysisState: 'completed',
    recommendedSteps: preset.playbookActions.map((p) => `${p.title} — ${p.detail}`),
    dataOrigin: 'sample',
  };
}

export async function analyzeEvent(
  eventId: string,
  fallbackAlert?: Alert,
  options?: { backendConnected?: boolean }
): Promise<ApiResult<ThreatAnalysis>> {
  const res = await fetchJsonWithTimeout<BackendThreatAnalysisPayload>(
    `/api/events/${encodeURIComponent(eventId)}/analyze`,
    { method: 'POST' }
  );

  if (res.ok) {
    return {
      data: normalizeThreatAnalysisFromApi(res.data, fallbackAlert),
      dataOrigin: 'backend',
      connectionState: 'connected',
      statusCode: res.status,
    };
  }

  // If backend is configured & reachable (responded with HTTP status) OR UI is in connected backend mode,
  // NEVER synthesize fake ML anomaly scores or fake AI explanations.
  const isLiveBackendContext =
    res.status !== undefined || Boolean(options?.backendConnected);
  if (isLiveBackendContext) {
    const unavailableDossier = buildUnavailableBackendDossier(eventId, fallbackAlert, {
      status: res.status,
      errorCode: res.errorCode,
      error: res.error,
    });
    return {
      data: unavailableDossier,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }

  const preset = INVESTIGATION_CASES[eventId];
  if (preset) {
    const matchedAlert =
      fallbackAlert ?? INITIAL_ALERTS.find((item) => item.event_id === eventId);
    return {
      data: hydrateDemoDossier(preset, matchedAlert),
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
    alertId: a.alert_id ?? null,
    timestamp: a.timestamp,
    host: a.host,
    sourceTool: a.source_tool,
    eventType: a.event_type,
    description: a.description,
    rawReference: a.raw_reference,
    vpc: 'VPC-0994',
    severity: a.severity,
    triageStatus: 'UNCONFIRMED TRIAGE',
    triageStage: 'Demo Sample Stage 1',
    investigationStatus: 'UNCONFIRMED TRIAGE (DEMO SAMPLE)',
    analysisState: 'completed',
    hasAnomalyScore: a.hasAnomalyScore !== false,
    anomalyScore: a.hasAnomalyScore !== false ? a.anomalyScore : null,
    mlScoreLabel:
      a.hasAnomalyScore !== false
        ? 'Demo ML Deviation Sample (Not live telemetry)'
        : 'Unscored Simulated Event',
    deviationScore: a.anomalyScore,
    deviationSummary: `${a.anomalyLabel} — Statistical baseline deviation on ${a.host}`,
    hypothesisTitle: `Potential ${a.event_type} (${a.tag})`,
    confidenceWeight: (a.anomalyScore / 100).toFixed(2),
    correlatedSensors: a.source_tool,
    isAiGenerated: true,
    dataOrigin: 'sample',
    modelName: 'TrailGuard-SecLLM-v2.4 (Demo Sample)',
    modelVersion: 'TrailGuard-SecLLM-v2.4 (Demo Sample)',
    analysisConfidence: Math.min(97, Math.max(76, a.anomalyScore - 3)),
    generatedAgo: 'Just now',
    tokensUsed: 286,
    narrativeParagraphs: [
      `At ${a.timestamp}, sensor ${a.source_tool} recorded ${a.event_type.toLowerCase()} originating from ${a.attributes.originIp} targeting ${a.attributes.userTarget}.`,
      `${a.description}. Observed process path (${a.attributes.spawnedChild}) produced a demo deviation score of ${a.anomalyScore}/100 (sample heuristic).`,
    ],
    recommendedSteps: [
      `Propose Host Quarantine: ${a.hostKey} — Stage isolation proposal for ${a.host}`,
      `Propose Credential Review: ${a.attributes.userTarget} — Stage review for session ${a.attributes.sessionTty}`,
    ],
    playbookActions: [
      {
        icon: 'lock_reset',
        title: `Propose Host Quarantine: ${a.hostKey}`,
        detail: `Stage isolation proposal for ${a.host} (Demo dry-run)`,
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
        severity: toShortSeverity(a.severity),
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
      targetStatus: 'Monitoring Active (Demo Mode)',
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
