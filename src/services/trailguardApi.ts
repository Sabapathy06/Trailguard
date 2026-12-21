import type { NotificationChannelStatus, RestrictedFolder, RestrictedFolderHistoryEntry, RestrictedFolderUnlockResult } from '../types/soc';
import {
  AgentHealthStatus,
  Alert,
  AttackScenario,
  AuditEntry,
  AuthSession,
  AuthStatus,
  AuthUser,
  BackendConnectionState,
  BenchmarkReport,
  DashboardMetrics,
  DataOrigin,
  FileCaptureRecord,
  Incident,
  IncidentNote,
  IncidentStatus,
  ResponseQueueItem,
  SecurityEvent,
  Severity,
  SoarActiveResponseConfig,
  SoarTierSummary,
  StreamConnectionState,
  SystemStatus,
  ThreatAnalysis,
  TimelineStep,
  TimeRangeFilter,
  UserRole,
} from '../types/soc';
import {
  computeDashboardMetrics,
  computeRelativeTime,
  formatDatabaseLabel,
  formatDisplayTimestamp,
  parseTimestampMs,
  sanitizeApiUrlForDisplay,
} from '../utils/socAnalytics';

export interface ApiResult<T> {
  data: T;
  dataOrigin: DataOrigin;
  connectionState: BackendConnectionState;
  statusCode?: number;
  totalCount?: number;
  hasMore?: boolean;
  error?: string;
}

const AUTH_SESSION_STORAGE_KEY = 'trailguard.auth_session';
const API_BASE_URL_STORAGE_KEY = 'trailguard.api_base_url';

export const DEFAULT_API_TIMEOUT_MS = 15_000;
export const COLD_START_API_TIMEOUT_MS = 25_000;

let runtimeApiBaseUrlOverride: string | null = null;
let inMemoryAuthSession: AuthSession | null = null;

function readStorage(storageKind: 'session' | 'local', key: string): string | null {
  try {
    const store =
      storageKind === 'session'
        ? typeof sessionStorage !== 'undefined'
          ? sessionStorage
          : null
        : typeof localStorage !== 'undefined'
          ? localStorage
          : null;
    return store ? store.getItem(key) : null;
  } catch {
    return null;
  }
}

function writeStorage(storageKind: 'session' | 'local', key: string, value: string | null): void {
  try {
    const store =
      storageKind === 'session'
        ? typeof sessionStorage !== 'undefined'
          ? sessionStorage
          : null
        : typeof localStorage !== 'undefined'
          ? localStorage
          : null;
    if (!store) return;
    if (value === null) {
      store.removeItem(key);
    } else {
      store.setItem(key, value);
    }
  } catch {
    // Ignore unavailable or quota-restricted Web Storage
  }
}

function parseStoredAuthSession(raw: string | null): AuthSession | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<AuthSession>;
    if (
      parsed &&
      typeof parsed.token === 'string' &&
      parsed.token.trim().length > 0 &&
      parsed.user &&
      typeof parsed.user.username === 'string' &&
      typeof parsed.user.role === 'string'
    ) {
      return parsed as AuthSession;
    }
  } catch {
    // Ignore malformed JSON in sessionStorage
  }
  return null;
}

export function getAuthSession(): AuthSession | null {
  if (inMemoryAuthSession) {
    return inMemoryAuthSession;
  }
  const restored = parseStoredAuthSession(readStorage('session', AUTH_SESSION_STORAGE_KEY));
  if (restored) {
    inMemoryAuthSession = restored;
  }
  return inMemoryAuthSession;
}

export function setAuthSession(session: AuthSession | null): void {
  inMemoryAuthSession = session;
  writeStorage('session', AUTH_SESSION_STORAGE_KEY, session ? JSON.stringify(session) : null);
}

export function clearAuthSession(): void {
  setAuthSession(null);
}

export function getApiBaseUrl(): string {
  if (runtimeApiBaseUrlOverride !== null) {
    return runtimeApiBaseUrlOverride.replace(/\/+$/, '');
  }
  const saved = readStorage('local', API_BASE_URL_STORAGE_KEY);
  if (saved && saved.trim()) {
    return saved.trim().replace(/\/+$/, '');
  }
  const envBase =
    typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_BASE_URL
      ? String(import.meta.env.VITE_API_BASE_URL)
      : '';
  return envBase.trim().replace(/\/+$/, '');
}

export function setRuntimeApiBaseUrl(url: string): void {
  const trimmed = url.trim().replace(/\/+$/, '');
  runtimeApiBaseUrlOverride = trimmed;
  writeStorage('local', API_BASE_URL_STORAGE_KEY, trimmed ? trimmed : null);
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
    // FastAPI HTTPException(detail={"status": "error", "error": {"code", "message"}})
    // Used by backend/app/auth.py AuthError.
    if (obj.detail && typeof obj.detail === 'object' && !Array.isArray(obj.detail)) {
      const detailObj = obj.detail as Record<string, unknown>;
      if (detailObj.error && typeof detailObj.error === 'object') {
        const nested = detailObj.error as Record<string, unknown>;
        const code = typeof nested.code === 'string' ? nested.code : `HTTP_${status}`;
        const msg = typeof nested.message === 'string' ? nested.message : statusText;
        return { code, message: `${code}: ${msg}` };
      }
      if (typeof detailObj.message === 'string') {
        return { code: `HTTP_${status}`, message: `HTTP ${status}: ${detailObj.message}` };
      }
    }
    // FastAPI / Pydantic HTTP 422 validation error array: detail: [{ loc, msg, type }]
    if (Array.isArray(obj.detail) && obj.detail.length > 0) {
      const messages = obj.detail
        .map((item) => {
          if (!item || typeof item !== 'object') return null;
          const entry = item as { loc?: unknown; msg?: unknown };
          const msg = typeof entry.msg === 'string' ? entry.msg : null;
          if (!msg) return null;
          const locParts = Array.isArray(entry.loc)
            ? entry.loc.filter((part) => part !== 'body').map(String)
            : [];
          return locParts.length > 0 ? `${locParts.join('.')}: ${msg}` : msg;
        })
        .filter((m): m is string => Boolean(m));
      if (messages.length > 0) {
        return { code: 'validation_error', message: messages.join('; ') };
      }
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
  timeoutMs = DEFAULT_API_TIMEOUT_MS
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
  const activeSession = getAuthSession();
  if (activeSession?.token) {
    headers.Authorization = `Bearer ${activeSession.token}`;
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
          ? `Backend request timed out after ${timeoutMs % 1000 === 0 ? timeoutMs / 1000 : (timeoutMs / 1000).toFixed(1)}s.`
          : err.message
        : 'Unable to reach FastAPI backend.';
    return { ok: false, errorCode: isAbort ? 'TIMEOUT' : 'NETWORK_ERROR', error: message };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkHealth(): Promise<SystemStatus> {
  const baseUrl = getApiBaseUrl();
  const safeBaseUrl = sanitizeApiUrlForDisplay(baseUrl);
  const isoTimestamp = new Date().toISOString();
  const checkedAt = isoTimestamp.slice(11, 19) + ' UTC';

  if (!baseUrl) {
    return {
      service_name: 'TrailGuard FastAPI Backend',
      connection_status: 'disconnected',
      last_updated: isoTimestamp,
      lastSuccessfulSync: null,
      connectionState: 'disconnected',
      apiBaseUrl: safeBaseUrl,
      latencyMs: null,
      dataOrigin: 'none',
      message: 'FastAPI backend disconnected (VITE_API_BASE_URL not configured). No live data is loaded.',
      error: 'VITE_API_BASE_URL is not configured.',
      lastChecked: checkedAt,
      tools: [
        { name: 'FastAPI Core API', status: 'disconnected', detail: 'No VITE_API_BASE_URL set' },
        { name: 'Backend Database', status: 'unavailable', detail: 'No backend data loaded' },
        { name: 'Event Ingestion Pipeline', status: 'disconnected', detail: 'Backend not configured' },
        { name: 'Incident Read API', status: 'disconnected', detail: 'Backend not configured' },
        { name: 'ML & AI Investigation Service', status: 'unavailable', detail: 'Backend not configured' },
        { name: 'SOAR & Audit Ledger API', status: 'unavailable', detail: 'Backend endpoints not configured' },
      ],
    };
  }

  const res = await fetchJsonWithTimeout<{
    status?: string;
    database?: string;
    database_backend?: string;
    service_name?: string;
    connection_status?: BackendConnectionState;
    last_updated?: string;
    services?: Record<string, string>;
    ml?: SystemStatus['ml'];
    ai?: SystemStatus['ai'];
    auth?: SystemStatus['auth'];
  }>('/health', {}, COLD_START_API_TIMEOUT_MS);

  if (!res.ok || res.data?.status === 'error') {
    const errDetail = res.ok ? 'Backend reported health error status' : res.error;
    const errDbBackend = res.ok ? res.data?.database_backend : undefined;
    const errDbLabel = formatDatabaseLabel(errDbBackend);
    return {
      service_name: 'TrailGuard FastAPI Backend',
      connection_status: 'disconnected',
      last_updated: isoTimestamp,
      lastSuccessfulSync: null,
      database: res.ok ? res.data?.database ?? 'error' : 'disconnected',
      databaseBackend: errDbBackend,
      connectionState: 'disconnected',
      apiBaseUrl: safeBaseUrl,
      latencyMs: null,
      dataOrigin: 'none',
      message: `FastAPI backend disconnected (${errDetail}). No live data is loaded.`,
      error: errDetail,
      lastChecked: checkedAt,
      tools: [
        { name: 'FastAPI Core API', status: 'disconnected', detail: errDetail },
        { name: errDbLabel, status: 'unavailable', detail: 'Backend unreachable' },
        { name: 'Event Ingestion Pipeline', status: 'disconnected', detail: 'Backend unreachable' },
        { name: 'Incident Read API', status: 'disconnected', detail: 'Backend unreachable' },
        { name: 'ML & AI Investigation Service', status: 'unavailable', detail: 'Backend unreachable' },
        { name: 'SOAR & Audit Ledger API', status: 'unavailable', detail: 'Backend unreachable' },
      ],
    };
  }

  const serviceName = res.data?.service_name || 'TrailGuard API';
  const lastUpdated = res.data?.last_updated || isoTimestamp;
  const dbStatus = res.data?.database || 'connected';
  const dbBackend = res.data?.database_backend;
  const dbLabel = formatDatabaseLabel(dbBackend);
  let mlInfo = res.data?.ml;
  let aiInfo = res.data?.ai;
  const authInfo = res.data?.auth;
  const currentSession = getAuthSession();
  const hasSession = Boolean(currentSession?.token);

  if (!mlInfo || !aiInfo) {
    const mlRes = await fetchJsonWithTimeout<{
      ml?: SystemStatus['ml'];
      ai?: SystemStatus['ai'];
    }>('/api/ml/status');
    if (mlRes.ok) {
      mlInfo = mlInfo ?? mlRes.data?.ml;
      aiInfo = aiInfo ?? mlRes.data?.ai;
    }
  }

  const mlDetail = mlInfo
    ? `${mlInfo.model_version}${mlInfo.is_provisional ? ' (provisional baseline)' : ` (${mlInfo.training_samples} samples)`} Â· AI: ${aiInfo?.configured ? aiInfo.model : 'local synthesis (external LLM not configured)'}`
    : 'POST /api/events/{event_id}/analyze active';

  return {
    service_name: serviceName,
    connection_status: 'connected',
    last_updated: lastUpdated,
    lastSuccessfulSync: isoTimestamp,
    database: dbStatus,
    databaseBackend: dbBackend,
    connectionState: 'connected',
    apiBaseUrl: safeBaseUrl,
    latencyMs: res.latencyMs,
    dataOrigin: 'backend',
    ml: mlInfo,
    ai: aiInfo,
    auth: authInfo,
    message: `Connected to ${serviceName} at ${safeBaseUrl} (${res.latencyMs}ms Â· ${dbLabel} ${dbStatus}).`,
    error: null,
    lastChecked: checkedAt,
    tools: [
      { name: 'FastAPI Core API', status: 'connected', detail: `HTTP 200 Â· ${res.latencyMs}ms` },
      {
        name: dbLabel,
        status: dbStatus === 'connected' ? 'connected' : 'unavailable',
        detail: `${dbLabel}: ${dbStatus} (/api/alerts, /api/incidents, /api/metrics)`,
      },
      {
        name: 'Event Ingestion Pipeline',
        status: dbStatus === 'connected' ? 'connected' : 'unavailable',
        detail: 'POST /api/events/ingest, /wazuh & /telemetry active',
      },
      {
        name: 'Incident & Operations API',
        status: dbStatus === 'connected' ? 'connected' : 'unavailable',
        detail: hasSession
          ? `Signed in (${currentSession?.user.username} Â· ${currentSession?.user.role})`
          : 'GET /api/incidents active Â· Sign in for write triage',
      },
      {
        name: 'ML & AI Investigation Service',
        status: dbStatus === 'connected' ? 'connected' : 'unavailable',
        detail: mlDetail,
      },
      {
        name: 'SOAR Active Response & Audit Ledger',
        status: hasSession ? 'connected' : 'disconnected',
        detail: hasSession
          ? 'Authenticated RBAC session Â· Admin required for approve/reject/rollback'
          : 'Sign in required for SOAR proposals & /api/audit',
      },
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

export interface BackendIncidentPayload
  extends Omit<
    Partial<Incident>,
    | 'notes'
    | 'timeline'
    | 'linkedAlertId'
    | 'investigationStatus'
    | 'anomalyScore'
    | 'primaryHost'
    | 'assignee'
  > {
  created_at?: string | null;
  updated_at?: string | null;
  host?: string | null;
  primaryHost?: string | null;
  assignee?: string | null;
  timeline?: unknown;
  events?: unknown;
  correlated_timeline?: unknown;
  notes?: unknown;
  investigation_notes?: unknown;
  analyst_notes?: unknown;
  investigation_status?: string | null;
  investigationStatus?: string | null;
  anomaly_score?: number | null;
  anomalyScore?: number | null;
  linked_alert_id?: string | null;
  linkedAlertId?: string | null;
  linked_event_id?: string | null;
  event_id?: string | null;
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
      (hasSourceTool ? `${sourceTool} Â· backend` : 'Not provided by /api/alerts'),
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

function parseIncidentTimeline(rawInput: unknown): {
  supported: boolean;
  steps: TimelineStep[];
} {
  if (!Array.isArray(rawInput)) {
    return { supported: false, steps: [] };
  }

  const normalized = rawInput
    .map((item, idx): { step: TimelineStep; orderIdx: number } | null => {
      if (typeof item === 'string') {
        const text = item.trim();
        if (!text) return null;
        return {
          orderIdx: idx,
          step: {
            time: 'Timestamp unavailable',
            title: 'Incident Event',
            badge: 'Backend',
            severity: 'medium',
            description: text,
            timestampMs: null,
          },
        };
      }
      if (!item || typeof item !== 'object') return null;
      const obj = item as Record<string, unknown>;
      const rawTime = obj.timestamp ?? obj.time ?? obj.created_at;
      const ms = parseTimestampMs(rawTime);
      const time =
        ms !== null
          ? formatDisplayTimestamp(rawTime)
          : typeof obj.time === 'string' && obj.time.trim()
            ? obj.time.trim()
            : 'Timestamp unavailable';
      const title =
        (typeof obj.title === 'string' && obj.title.trim()) ||
        (typeof obj.event_type === 'string' && obj.event_type.trim()) ||
        'Backend Timeline Event';
      const badge =
        (typeof obj.badge === 'string' && obj.badge.trim()) ||
        (typeof obj.source_tool === 'string' && obj.source_tool.trim()) ||
        (typeof obj.source === 'string' && obj.source.trim()) ||
        'Backend';
      const description =
        (typeof obj.description === 'string' && obj.description.trim()) ||
        (typeof obj.summary === 'string' && obj.summary.trim()) ||
        (typeof obj.message === 'string' && obj.message.trim()) ||
        'No event detail provided.';
      const rawSev = String(obj.severity ?? 'medium').trim().toLowerCase();
      const severity: TimelineStep['severity'] =
        rawSev === 'critical' ||
        rawSev === 'high' ||
        rawSev === 'medium' ||
        rawSev === 'low' ||
        rawSev === 'primary' ||
        rawSev === 'secondary'
          ? rawSev
          : 'medium';

      return {
        orderIdx: idx,
        step: {
          time,
          title,
          badge,
          severity,
          description,
          timestampMs: ms,
        },
      };
    })
    .filter((entry): entry is { step: TimelineStep; orderIdx: number } => entry !== null);

  // Chronological order ascending when valid timestamps exist; fallback preserves index
  normalized.sort((a, b) => {
    const ams = a.step.timestampMs ?? null;
    const bms = b.step.timestampMs ?? null;
    if (ams !== null && bms !== null) {
      return ams - bms || a.orderIdx - b.orderIdx;
    }
    if (ams !== null) return -1;
    if (bms !== null) return 1;
    return a.orderIdx - b.orderIdx;
  });

  return {
    supported: true,
    steps: normalized.map((entry) => entry.step),
  };
}

function parseIncidentNotes(raw: BackendIncidentPayload): {
  supported: boolean;
  notes: IncidentNote[];
} {
  const candidate = raw.notes ?? raw.investigation_notes ?? raw.analyst_notes;
  if (!Array.isArray(candidate)) {
    return { supported: false, notes: [] };
  }

  const parsed: IncidentNote[] = [];
  for (let idx = 0; idx < candidate.length; idx += 1) {
    const item = candidate[idx];
    if (typeof item === 'string') {
      const content = item.trim();
      if (!content) continue;
      parsed.push({
        id: `note-${idx + 1}`,
        content,
        author: null,
        timestamp: null,
        rawTimestamp: null,
      });
      continue;
    }
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const content =
      (typeof obj.content === 'string' && obj.content.trim()) ||
      (typeof obj.note === 'string' && obj.note.trim()) ||
      (typeof obj.text === 'string' && obj.text.trim()) ||
      (typeof obj.body === 'string' && obj.body.trim()) ||
      (typeof obj.summary === 'string' && obj.summary.trim()) ||
      '';
    if (!content) continue;

    const author =
      (typeof obj.author === 'string' && obj.author.trim()) ||
      (typeof obj.analyst === 'string' && obj.analyst.trim()) ||
      (typeof obj.created_by === 'string' && obj.created_by.trim()) ||
      (typeof obj.user === 'string' && obj.user.trim()) ||
      null;
    const rawTs = obj.timestamp ?? obj.created_at ?? obj.updated_at;
    const ms = parseTimestampMs(rawTs);
    const timestamp = ms !== null ? formatDisplayTimestamp(rawTs) : null;

    parsed.push({
      id: typeof obj.id === 'string' && obj.id.trim() ? obj.id.trim() : `note-${idx + 1}`,
      content,
      author,
      timestamp,
      rawTimestamp: typeof rawTs === 'string' ? rawTs : null,
    });
  }

  return { supported: true, notes: parsed };
}

function deriveInitials(name: string): string {
  const cleaned = name.replace(/\([^)]*\)/g, ' ').trim();
  const parts = cleaned.split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'â€”';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0] ?? ''}${parts[parts.length - 1][0] ?? ''}`.toUpperCase();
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
  const updatedAt = raw.updated_at ? formatDisplayTimestamp(raw.updated_at) : null;
  const relativeLabel = computeRelativeTime(rawTimestamp);
  const title =
    (typeof raw.title === 'string' && raw.title.trim()) || `${incidentId}: Security Incident`;
  const shortTitle =
    (typeof raw.shortTitle === 'string' && raw.shortTitle.trim()) ||
    title.replace(/^INC-[^:]+:\s*/i, '');
  const description =
    (typeof raw.description === 'string' && raw.description.trim()) ||
    (typeof raw.signalSummary === 'string' && raw.signalSummary.trim()) ||
    'No incident description provided by backend.';

  const providedHost =
    (typeof raw.primaryHost === 'string' && raw.primaryHost.trim()) ||
    (typeof raw.host === 'string' && raw.host.trim()) ||
    '';
  const hasPrimaryHost = providedHost.length > 0;
  const primaryHost = hasPrimaryHost ? providedHost : 'Unavailable';

  const providedAssignee =
    typeof raw.assignee === 'string' && raw.assignee.trim() ? raw.assignee.trim() : '';
  const hasAssignee = providedAssignee.length > 0;
  const assignee = hasAssignee ? providedAssignee : 'Unavailable';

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

  const timelineParsed = parseIncidentTimeline(
    raw.timeline ?? raw.correlated_timeline ?? raw.events
  );
  const notesParsed = parseIncidentNotes(raw);
  const signals = Array.isArray(raw.signals) ? raw.signals : [];
  const tactics = Array.isArray(raw.tactics)
    ? raw.tactics.filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
    : [];

  const investigationStatus =
    (typeof raw.investigation_status === 'string' && raw.investigation_status.trim()) ||
    (typeof raw.investigationStatus === 'string' && raw.investigationStatus.trim()) ||
    null;
  const hasInvestigationStatus = Boolean(investigationStatus);

  const parsedScore = parseMlAnomalyScore(raw.anomaly_score ?? raw.anomalyScore);
  const hasAnomalyScore = parsedScore.hasScore;
  const anomalyScore = parsedScore.score;

  const providedRecommendation =
    typeof raw.recommendation === 'string' && raw.recommendation.trim()
      ? raw.recommendation.trim()
      : '';
  const hasRecommendation = providedRecommendation.length > 0;

  const providedLinkedEventId =
    (typeof raw.linkedAlertId === 'string' && raw.linkedAlertId.trim()) ||
    (typeof raw.linked_alert_id === 'string' && raw.linked_alert_id.trim()) ||
    (typeof raw.linked_event_id === 'string' && raw.linked_event_id.trim()) ||
    (typeof raw.event_id === 'string' && raw.event_id.trim()) ||
    null;

  const signalSummary =
    (typeof raw.signalSummary === 'string' && raw.signalSummary.trim()) ||
    (signals.length > 0
      ? `${signals.length} correlated signal${signals.length === 1 ? '' : 's'}`
      : 'Not provided by /api/incidents');

  return {
    id: (typeof raw.id === 'string' && raw.id.trim()) || incidentId,
    incident_id: incidentId,
    title,
    shortTitle,
    priority: raw.priority || priorityMap[severity],
    severity,
    status,
    statusLabel: raw.statusLabel || statusLabelMap[status],
    timestamp,
    updatedAt,
    description,
    timeLabel: raw.timeLabel || relativeLabel,
    slaCountdown: raw.slaCountdown,
    primaryHost,
    hasPrimaryHost,
    tierBadge: raw.tierBadge,
    signalSummary,
    assignee,
    hasAssignee,
    assigneeInitials: raw.assigneeInitials || (hasAssignee ? deriveInitials(assignee) : 'â€”'),
    assigneeType:
      raw.assigneeType ||
      (hasAssignee && assignee.toLowerCase().includes('kova')
        ? 'mk'
        : hasAssignee && assignee.toLowerCase().includes('soar')
          ? 'automation'
          : hasAssignee
            ? 'sa'
            : 'unassigned'),
    footerRight:
      raw.footerRight ||
      (updatedAt ? `Updated ${updatedAt}` : 'FastAPI Synced (Read-Only)'),
    openedAt: raw.openedAt || timestamp,
    blastRadiusLabel: raw.blastRadiusLabel || `SEVERITY: ${severity.toUpperCase()}`,
    tactics,
    vectors: Array.isArray(raw.vectors) ? raw.vectors : [],
    isSampleData: false,
    dataOrigin: 'backend',
    investigationStatus,
    hasInvestigationStatus,
    anomalyScore,
    hasAnomalyScore,
    hasTimeline: timelineParsed.steps.length > 0,
    notes: notesParsed.notes,
    hasNotes: notesParsed.notes.length > 0,
    notesSupported: notesParsed.supported,
    hasRecommendation,
    scope: raw.scope || {
      primaryTarget: primaryHost,
      primaryTargetSub: hasPrimaryHost ? 'Backend Incident Target' : 'Host not provided by /api/incidents',
      sourceOrigin: hasAssignee ? assignee : 'Not provided by API',
      sourceOriginSub: updatedAt ? `Updated ${updatedAt}` : 'Read-Only Backend Record',
      detectedTactic: tactics.length > 0 ? tactics[0] : 'Unavailable',
      detectedTacticSub: tactics.length > 0 ? shortTitle : 'No MITRE tactic returned by API',
      aiConfidence: hasAnomalyScore && anomalyScore !== null ? `${anomalyScore} / 100` : 'Unavailable',
      aiEngine: hasAnomalyScore ? 'Backend ML Anomaly Score' : 'Not scored by /api/incidents',
    },
    timeline: timelineParsed.steps,
    signals,
    playbookName: raw.playbookName || 'Stage Triage Playbook Proposal',
    isolateTarget:
      raw.isolateTarget ||
      (hasPrimaryHost ? `Stage ${primaryHost} Isolation` : 'Stage Host Isolation'),
    recommendation: hasRecommendation
      ? providedRecommendation
      : 'No AI or analyst recommendation returned by /api/incidents.',
    linkedAlertId: providedLinkedEventId,
    rawPayload: raw as Record<string, unknown>,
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

async function fetchAlertsPage(options?: {
  limit?: number;
  offset?: number;
}): Promise<ApiResult<Alert[]> & { hasHeaderTotal?: boolean }> {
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
      data: [],
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  const rows = unwrapCollection<BackendAlertPayload>(res.data, ['items', 'alerts', 'data']);
  const normalized = rows.map((a, idx) => normalizeAlertFromApi(a, idx));
  const uniqueAlerts = deduplicateByKey(normalized, (a) => a.event_id);
  const rawTotalHeader = res.headers.get('X-Total-Count');
  const parsedTotal = rawTotalHeader !== null ? Number(rawTotalHeader) : NaN;
  const hasHeaderTotal = Number.isFinite(parsedTotal) && parsedTotal >= 0;
  return {
    data: uniqueAlerts,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
    totalCount: hasHeaderTotal ? parsedTotal : uniqueAlerts.length,
    hasHeaderTotal,
  };
}

export async function fetchAlerts(options?: {
  limit?: number;
  offset?: number;
}): Promise<ApiResult<Alert[]>> {
  const page = await fetchAlertsPage(options);
  const { hasHeaderTotal: _unused, ...result } = page;
  return result;
}

export async function fetchAllAlerts(options?: {
  pageSize?: number;
  maxAlerts?: number;
  offset?: number;
}): Promise<ApiResult<Alert[]>> {
  const pageSize = Math.min(100, Math.max(1, Math.floor(options?.pageSize ?? 100)));
  const maxAlerts = Math.max(1, Math.floor(options?.maxAlerts ?? 500));
  const startOffset = Math.max(0, Math.floor(options?.offset ?? 0));

  let offset = startOffset;
  let collected: Alert[] = [];
  let knownTotal: number | undefined;
  let hasExactTotal = false;
  let lastStatusCode: number | undefined;

  while (collected.length < maxAlerts) {
    const requestedLimit = Math.min(pageSize, maxAlerts - collected.length);
    const page = await fetchAlertsPage({ limit: requestedLimit, offset });
    if (page.dataOrigin !== 'backend') {
      if (collected.length === 0) {
        return {
          data: [],
          dataOrigin: 'none',
          connectionState: page.connectionState,
          statusCode: page.statusCode,
          error: page.error,
        };
      }
      return {
        data: collected,
        dataOrigin: 'backend',
        connectionState: 'connected',
        statusCode: page.statusCode ?? lastStatusCode,
        totalCount: knownTotal ?? collected.length,
        hasMore: hasExactTotal ? startOffset + collected.length < (knownTotal ?? 0) : true,
        error: page.error,
      };
    }

    lastStatusCode = page.statusCode;
    if (page.hasHeaderTotal && page.totalCount !== undefined) {
      knownTotal = page.totalCount;
      hasExactTotal = true;
    }

    if (page.data.length === 0) {
      break;
    }

    collected = deduplicateByKey([...collected, ...page.data], (a) => a.event_id);
    offset += page.data.length;

    if (page.data.length < requestedLimit) {
      break;
    }
    if (hasExactTotal && knownTotal !== undefined && offset >= knownTotal) {
      break;
    }
  }

  const finalAlerts = collected.slice(0, maxAlerts);
  const totalCount = hasExactTotal && knownTotal !== undefined ? knownTotal : startOffset + finalAlerts.length;
  const hasMore = hasExactTotal && knownTotal !== undefined
    ? startOffset + finalAlerts.length < knownTotal
    : finalAlerts.length >= maxAlerts;

  return {
    data: finalAlerts,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: lastStatusCode ?? 200,
    totalCount,
    hasMore,
  };
}

export async function fetchIncidents(): Promise<ApiResult<Incident[]>> {
  const res = await fetchJsonWithTimeout<unknown>('/api/incidents');
  if (!res.ok) {
    return {
      data: [],
      dataOrigin: 'none',
      connectionState: 'disconnected',
      statusCode: res.status,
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
    statusCode: res.status,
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
      data: computeDashboardMetrics(fallbackAlerts, fallbackIncidents, timeRange, 'none'),
      dataOrigin: 'none',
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
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  if (res.status !== 201) {
    return {
      data: event,
      dataOrigin: 'none',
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
    refreshError: refreshErrors.length > 0 ? refreshErrors.join(' Â· ') : undefined,
  };
}

export interface BackendThreatAnalysisPayload extends Partial<ThreatAnalysis> {
  event_id?: string | null;
  alert_id?: string | null;
  created_at?: string | null;
  analyzed_at?: string | null;
  source_tool?: string | null;
  event_type?: string | null;
  title?: string | null;
  raw_reference?: string | null;
  input_event_reference?: string | null;
  score?: number | null;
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
  recommendations?: Array<string | { title?: string; detail?: string }> | null;
  recommended_next_steps?: Array<string | { title?: string; detail?: string }> | null;
  recommended_steps?: Array<string | { title?: string; detail?: string }> | null;
  recommended_actions?: Array<string | { title?: string; detail?: string }> | null;
  analysis_confidence?: number | null;
  tokens_used?: number | null;
  evidence?: Array<Record<string, unknown>> | null;
  ai_provider?: string | null;
  provider_status?: string | null;
  detection_rules?: string[] | null;
  correlated_event_ids?: string[] | null;
  mitre_phases?: Array<{
    phase?: string;
    code?: string;
    title?: string;
    detail?: string;
    color?: 'secondary' | 'high' | 'critical';
  }> | null;
  evidence_claims?: Array<{
    statement?: string;
    evidence_ids?: string[];
    rejected_evidence_ids?: string[];
    verified?: boolean;
  }> | null;
  prompt_injection_detected?: boolean | null;
  prompt_injection_signals?: string[] | null;
  uncertain_flags?: string[] | null;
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
    (typeof raw.input_event_reference === 'string' && raw.input_event_reference.trim()) ||
    fallbackAlert?.raw_reference ||
    'Unavailable';
  const severity = normalizeSeverity(raw.severity ?? fallbackAlert?.severity);

  const parsedBackendScore = parseMlAnomalyScore(
    raw.anomaly_score ?? raw.anomalyScore ?? raw.score ?? raw.deviationScore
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

  const isRuleBasedPriority = Boolean(
    modelVersion && /severity-priority|rule[-_]?based/i.test(modelVersion)
  );

  const narrativeParagraphs = parseNarrativeParagraphs(
    raw.narrativeParagraphs,
    raw.ai_explanation,
    raw.aiExplanation,
    raw.explanation,
    raw.summary,
    fallbackAlert?.aiExplanation
  );

  const explicitInvestigationStatus =
    (typeof raw.investigation_status === 'string' && raw.investigation_status.trim()) ||
    (typeof raw.investigationStatus === 'string' && raw.investigationStatus.trim()) ||
    (typeof raw.status === 'string' && raw.status.trim()) ||
    null;

  const hasCompletedAnalysisPayload =
    narrativeParagraphs.length > 0 || parsedBackendScore.hasScore;

  const rawInvestigationStatus =
    explicitInvestigationStatus ||
    (!hasCompletedAnalysisPayload ? fallbackAlert?.investigationStatus || null : null);

  const recommendedSteps =
    parseRecommendedStrings(
      raw.recommended_next_steps ??
        raw.recommended_steps ??
        raw.recommended_actions ??
        raw.recommendations ??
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

  const isProvisionalMl = Boolean(modelVersion && /provisional/i.test(modelVersion));
  const rawMitrePhases = Array.isArray(raw.mitrePhases)
    ? raw.mitrePhases
    : Array.isArray(raw.mitre_phases)
      ? raw.mitre_phases.map((m) => ({
          phase: String(m.phase || 'Detection'),
          code: String(m.code || 'T0000'),
          title: String(m.title || 'Rule Match'),
          detail: String(m.detail || 'Matched detection rule'),
          color: m.color === 'critical' || m.color === 'secondary' ? m.color : ('high' as const),
        }))
      : [];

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
        ? isRuleBasedPriority
          ? 'Rule-Based Priority Scored (Unconfirmed)'
          : isProvisionalMl
            ? 'Provisional Statistical & Rule Scored'
            : 'ML/AI Analyzed (Unconfirmed)'
        : 'Pending Backend Analysis'),
    investigationStatus: normalizedInvestigationStatus,
    analysisState,
    hasAnomalyScore,
    anomalyScore,
    mlScoreLabel:
      (typeof raw.ml_score_label === 'string' && raw.ml_score_label.trim()) ||
      (typeof raw.mlScoreLabel === 'string' && raw.mlScoreLabel.trim()) ||
      (hasAnomalyScore
        ? isRuleBasedPriority
          ? 'Rule-Based Severity Priority Score (Not an ML model or confirmed attack)'
          : isProvisionalMl
            ? 'Provisional Cold-Start Statistical Score (Not confirmed cyberattack)'
            : 'IsolationForest ML-Derived Anomaly Score (Not a confirmed cyberattack)'
        : 'Unavailable (Not scored by backend ML model)'),
    deviationScore: anomalyScore ?? 0,
    deviationSummary:
      (typeof raw.deviationSummary === 'string' && raw.deviationSummary.trim()) ||
      (hasAnomalyScore && anomalyScore !== null
        ? isRuleBasedPriority
          ? `Rule-based severity priority (${anomalyScore}/100) from ${severity} severity â€” not an ML anomaly or confirmed attack`
          : `Statistical anomaly deviation (${anomalyScore}/100 Â· ${modelVersion ?? 'ML'}) â€” analyst verification required`
        : 'No ML anomaly score returned by backend'),
    hypothesisTitle:
      (typeof raw.hypothesisTitle === 'string' && raw.hypothesisTitle.trim()) || eventType,
    confidenceWeight:
      (typeof raw.confidenceWeight === 'string' && raw.confidenceWeight.trim()) ||
      (analysisConfidence !== null ? (analysisConfidence / 100).toFixed(2) : 'Unavailable'),
    correlatedSensors:
      (typeof raw.correlatedSensors === 'string' && raw.correlatedSensors.trim()) || sourceTool,
    isAiGenerated: Boolean(
      raw.is_ai_generated ??
        raw.isAiGenerated ??
        (!isRuleBasedPriority && narrativeParagraphs.length > 0)
    ),
    aiProvider: typeof raw.ai_provider === 'string' ? raw.ai_provider : null,
    providerStatus: typeof raw.provider_status === 'string' ? raw.provider_status : null,
    detectionRules: Array.isArray(raw.detection_rules) ? raw.detection_rules.map(String) : null,
    correlatedEventIds: Array.isArray(raw.correlated_event_ids)
      ? raw.correlated_event_ids.map(String)
      : null,
    dataOrigin: 'backend',
    modelName: modelVersion ?? 'Unavailable',
    modelVersion,
    analysisConfidence,
    evidenceClaims: Array.isArray(raw.evidence_claims)
      ? raw.evidence_claims
          .filter((c) => c && typeof c.statement === 'string')
          .map((c) => ({
            statement: String(c.statement ?? ''),
            evidenceIds: Array.isArray(c.evidence_ids) ? c.evidence_ids.map(String) : [],
            rejectedEvidenceIds: Array.isArray(c.rejected_evidence_ids)
              ? c.rejected_evidence_ids.map(String)
              : [],
            verified: Boolean(c.verified),
          }))
      : [],
    promptInjectionDetected: Boolean(raw.prompt_injection_detected),
    promptInjectionSignals: Array.isArray(raw.prompt_injection_signals)
      ? raw.prompt_injection_signals.map(String)
      : [],
    uncertainFlags: Array.isArray(raw.uncertain_flags) ? raw.uncertain_flags.map(String) : [],
    generatedAgo:
      (typeof raw.generatedAgo === 'string' && raw.generatedAgo.trim()) ||
      (typeof raw.analyzed_at === 'string' && raw.analyzed_at.trim()
        ? `${formatDisplayTimestamp(raw.analyzed_at)} (${computeRelativeTime(raw.analyzed_at)})`
        : analysisState === 'completed'
          ? 'Backend response'
          : 'Not generated'),
    tokensUsed,
    narrativeParagraphs,
    recommendedSteps,
    playbookActions,
    telemetryRows: rawTelemetry,
    blastRadiusNodes: raw.blastRadiusNodes ?? null,
    mitrePhases: rawMitrePhases,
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
  const isEventNotFound =
    status === 404 &&
    (codeLower === 'event_not_found' || msgLower.includes('no event exists'));
  const isUnimplemented = !isEventNotFound && (status === 404 || status === 501);

  const analysisState: ThreatAnalysis['analysisState'] =
    isMissingCredentials || isEventNotFound || isUnimplemented ? 'unavailable' : 'error';

  const investigationStatus = isMissingCredentials
    ? 'UNAVAILABLE Â· MISSING AI CREDENTIALS'
    : isEventNotFound
      ? 'UNAVAILABLE Â· EVENT NOT IN SECURITY_EVENTS'
      : isUnimplemented
        ? 'UNAVAILABLE Â· ENDPOINT NOT IMPLEMENTED'
        : 'ERROR Â· ANALYSIS FAILED';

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
      : 'ML anomaly score unavailable â€” backend scoring service not active',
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

  const unavailableDossier = buildUnavailableBackendDossier(eventId, fallbackAlert, {
    status: res.status,
    errorCode: res.errorCode,
    error: res.error,
  });
  return {
    data: unavailableDossier,
    dataOrigin: res.status !== undefined || Boolean(options?.backendConnected) ? 'backend' : 'none',
    connectionState: res.status !== undefined ? 'connected' : 'disconnected',
    statusCode: res.status,
    error: res.error,
  };
}

// ---------------------------------------------------------------------------
// Authenticated RBAC, Write Operations, SOAR Queue, Audit Ledger, and ML Ops
// ---------------------------------------------------------------------------

export async function fetchAuthStatus(): Promise<ApiResult<AuthStatus | null>> {
  const res = await fetchJsonWithTimeout<AuthStatus>(
    '/api/auth/status',
    {},
    COLD_START_API_TIMEOUT_MS
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function verifyAuthSession(): Promise<ApiResult<AuthUser | null>> {
  const session = getAuthSession();
  if (!session?.token) {
    return {
      data: null,
      dataOrigin: 'none',
      connectionState: 'disconnected',
    };
  }
  const res = await fetchJsonWithTimeout<AuthUser>('/api/auth/me');
  if (!res.ok) {
    if (res.status === 401) {
      clearAuthSession();
    }
    return {
      data: null,
      dataOrigin: res.status !== undefined ? 'backend' : 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  setAuthSession({ token: session.token, user: res.data });
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function bootstrapAdmin(payload: {
  username: string;
  password: string;
  display_name: string;
}): Promise<ApiResult<AuthSession | null>> {
  const res = await fetchJsonWithTimeout<{ access_token: string; user: AuthUser }>(
    '/api/auth/bootstrap',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    }
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  if (
    !res.data ||
    typeof res.data.access_token !== 'string' ||
    res.data.access_token.trim().length === 0 ||
    !res.data.user ||
    typeof res.data.user.username !== 'string' ||
    typeof res.data.user.role !== 'string'
  ) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: 'connected',
      statusCode: res.status,
      error: 'Authentication response was missing a valid access_token or user profile.',
    };
  }
  const session: AuthSession = { token: res.data.access_token, user: res.data.user };
  setAuthSession(session);
  return {
    data: session,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function loginUser(payload: {
  username: string;
  password: string;
}): Promise<ApiResult<AuthSession | null>> {
  const res = await fetchJsonWithTimeout<{ access_token: string; user: AuthUser }>(
    '/api/auth/login',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    }
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  if (
    !res.data ||
    typeof res.data.access_token !== 'string' ||
    res.data.access_token.trim().length === 0 ||
    !res.data.user ||
    typeof res.data.user.username !== 'string' ||
    typeof res.data.user.role !== 'string'
  ) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: 'connected',
      statusCode: res.status,
      error: 'Login response was missing a valid access_token or user profile.',
    };
  }
  const session: AuthSession = { token: res.data.access_token, user: res.data.user };
  setAuthSession(session);
  return {
    data: session,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

/**
 * Calls the existing Admin-only POST /api/auth/users endpoint defined in
 * backend/app/auth.py. Does NOT send unsupported fields (e.g., email).
 */
export async function createUserApi(payload: {
  username: string;
  password: string;
  role: UserRole;
  display_name: string;
}): Promise<ApiResult<AuthUser | null>> {
  const res = await fetchJsonWithTimeout<AuthUser>('/api/auth/users', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: res.status !== undefined ? 'backend' : 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function updateAlertStatusApi(
  alertId: string,
  status: 'active' | 'open' | 'triaged' | 'false_positive' | 'proposal_staged'
): Promise<ApiResult<Alert | null>> {
  const res = await fetchJsonWithTimeout<BackendAlertPayload>(
    `/api/alerts/${encodeURIComponent(alertId)}`,
    {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: normalizeAlertFromApi(res.data),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function createIncidentApi(payload: {
  title: string;
  description: string;
  severity: Severity;
  host?: string;
  assignee?: string;
  linked_event_id?: string;
  linked_alert_id?: string;
  tactics?: string[];
  recommendation?: string;
}): Promise<ApiResult<Incident | null>> {
  const res = await fetchJsonWithTimeout<BackendIncidentPayload>('/api/incidents', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: normalizeIncidentFromApi(res.data),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function updateIncidentApi(
  incidentId: string,
  payload: { status?: IncidentStatus; severity?: Severity; assignee?: string }
): Promise<ApiResult<Incident | null>> {
  const res = await fetchJsonWithTimeout<BackendIncidentPayload>(
    `/api/incidents/${encodeURIComponent(incidentId)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: normalizeIncidentFromApi(res.data),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function addIncidentNoteApi(
  incidentId: string,
  content: string
): Promise<ApiResult<IncidentNote | null>> {
  const res = await fetchJsonWithTimeout<{
    id: string;
    content: string;
    author: string;
    timestamp: string;
  }>(`/api/incidents/${encodeURIComponent(incidentId)}/notes`, {
    method: 'POST',
    body: JSON.stringify({ content }),
  });
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: {
      id: res.data.id,
      content: res.data.content,
      author: res.data.author,
      timestamp: formatDisplayTimestamp(res.data.timestamp),
      rawTimestamp: res.data.timestamp,
    },
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

interface BackendSoarRow {
  action_id: string;
  action: string;
  target: string;
  source_ref: string;
  requested_by: string;
  reviewed_by?: string | null;
  review_note?: string | null;
  execution_mode?: string;
  action_kind?: string | null;
  execution_detail?: string | null;
  can_rollback?: boolean;
  rolled_back_at?: string | null;
  rolled_back_by?: string | null;
  risk: 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'PENDING' | 'APPROVED_DRY_RUN' | 'EXECUTED' | 'REJECTED';
  created_at: string;
}

function normalizeSoarItem(row: BackendSoarRow): ResponseQueueItem {
  const statusMap: Record<BackendSoarRow['status'], ResponseQueueItem['status']> = {
    PENDING: 'PENDING BACKEND SOAR',
    APPROVED_DRY_RUN: 'APPROVED DRY-RUN',
    EXECUTED: 'EXECUTED',
    REJECTED: 'REJECTED',
  };
  return {
    id: row.action_id,
    action: row.action,
    target: row.target,
    sourceRef: row.source_ref,
    requestedBy: row.requested_by,
    timestamp: formatDisplayTimestamp(row.created_at),
    risk: row.risk,
    status: statusMap[row.status] ?? 'PENDING BACKEND SOAR',
    executionMode: row.execution_mode ?? 'dry_run',
    actionKind: row.action_kind ?? null,
    executionDetail: row.execution_detail ?? null,
    canRollback: Boolean(row.can_rollback),
    rolledBackAt: row.rolled_back_at ? formatDisplayTimestamp(row.rolled_back_at) : null,
    rolledBackBy: row.rolled_back_by ?? null,
    reviewedBy: row.reviewed_by ?? null,
    reviewNote: row.review_note ?? null,
    dataOrigin: 'backend',
  };
}

export async function fetchSoarQueueApi(): Promise<ApiResult<ResponseQueueItem[]>> {
  const res = await fetchJsonWithTimeout<BackendSoarRow[]>('/api/soar/queue');
  if (!res.ok) {
    return {
      data: [],
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: (Array.isArray(res.data) ? res.data : []).map(normalizeSoarItem),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function createSoarProposalApi(payload: {
  action: string;
  target: string;
  source_ref: string;
  risk: 'HIGH' | 'MEDIUM' | 'LOW';
  incident_id?: string;
  alert_id?: string;
}): Promise<ApiResult<ResponseQueueItem | null>> {
  const res = await fetchJsonWithTimeout<BackendSoarRow>('/api/soar/proposals', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: normalizeSoarItem(res.data),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function approveSoarActionApi(
  actionId: string,
  note?: string
): Promise<ApiResult<ResponseQueueItem | null>> {
  const res = await fetchJsonWithTimeout<BackendSoarRow>(
    `/api/soar/${encodeURIComponent(actionId)}/approve`,
    {
      method: 'POST',
      body: JSON.stringify({ note: note ?? 'Approved via TrailGuard SOC Console' }),
    }
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: normalizeSoarItem(res.data),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function rejectSoarActionApi(
  actionId: string,
  note?: string
): Promise<ApiResult<ResponseQueueItem | null>> {
  const res = await fetchJsonWithTimeout<BackendSoarRow>(
    `/api/soar/${encodeURIComponent(actionId)}/reject`,
    {
      method: 'POST',
      body: JSON.stringify({ note: note ?? 'Rejected via TrailGuard SOC Console' }),
    }
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: normalizeSoarItem(res.data),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function fetchSoarConfigApi(): Promise<ApiResult<SoarActiveResponseConfig | null>> {
  const res = await fetchJsonWithTimeout<SoarActiveResponseConfig>('/api/soar/config');
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function rollbackSoarActionApi(
  actionId: string,
  note?: string
): Promise<ApiResult<ResponseQueueItem | null>> {
  const res = await fetchJsonWithTimeout<BackendSoarRow>(
    `/api/soar/${encodeURIComponent(actionId)}/rollback`,
    {
      method: 'POST',
      body: JSON.stringify({ note: note ?? 'Rolled back via TrailGuard SOC Console' }),
    }
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: normalizeSoarItem(res.data),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function fetchAuditLogsApi(): Promise<ApiResult<AuditEntry[]>> {
  const res = await fetchJsonWithTimeout<
    Array<{
      audit_id: string;
      timestamp: string;
      actor: string;
      action: string;
      target: string;
      outcome: 'SUCCESS' | 'QUEUED' | 'FLAGGED';
      entry_hash: string;
    }>
  >('/api/audit');
  if (!res.ok) {
    return {
      data: [],
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: (Array.isArray(res.data) ? res.data : []).map((row) => ({
      id: row.audit_id,
      timestamp: formatDisplayTimestamp(row.timestamp),
      actor: row.actor,
      action: row.action,
      target: row.target,
      outcome: row.outcome,
      hash: row.entry_hash,
      dataOrigin: 'backend',
    })),
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function trainMlModelApi(): Promise<
  ApiResult<{ trained: boolean; model_version?: string; training_samples?: number } | null>
> {
  const res = await fetchJsonWithTimeout<{
    trained: boolean;
    model_version?: string;
    training_samples?: number;
  }>(
    '/api/ml/train',
    {
      method: 'POST',
      body: JSON.stringify({ include_synthetic_baseline: false }),
    },
    COLD_START_API_TIMEOUT_MS
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function fetchLatestBenchmarkApi(): Promise<
  ApiResult<{
    available: boolean;
    benchmark: BenchmarkReport | null;
    ml_status?: Record<string, unknown> | null;
  } | null>
> {
  const res = await fetchJsonWithTimeout<{
    available: boolean;
    benchmark: BenchmarkReport | null;
    ml_status?: Record<string, unknown> | null;
  }>('/api/benchmarks/latest');
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function runBenchmarkApi(): Promise<ApiResult<BenchmarkReport | null>> {
  const res = await fetchJsonWithTimeout<BenchmarkReport>(
    '/api/benchmarks/run',
    { method: 'POST', body: JSON.stringify({}) },
    COLD_START_API_TIMEOUT_MS
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function fetchScenariosApi(): Promise<ApiResult<AttackScenario[]>> {
  const res = await fetchJsonWithTimeout<{ scenarios: AttackScenario[] }>('/api/scenarios');
  if (!res.ok) {
    return {
      data: [],
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: Array.isArray(res.data?.scenarios) ? res.data.scenarios : [],
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function runScenarioApi(scenarioId: string): Promise<
  ApiResult<{
    scenario_id: string;
    events_ingested: number;
    alerts_created: number;
    incident_ids: string[];
  } | null>
> {
  const res = await fetchJsonWithTimeout<{
    scenario_id: string;
    events_ingested: number;
    alerts_created: number;
    incident_ids: string[];
  }>(
    '/api/scenarios/run',
    { method: 'POST', body: JSON.stringify({ scenario_id: scenarioId }) },
    COLD_START_API_TIMEOUT_MS
  );
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function fetchSoarTiersApi(): Promise<ApiResult<SoarTierSummary | null>> {
  const res = await fetchJsonWithTimeout<SoarTierSummary>('/api/soar/tiers');
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function fetchAgentHealthApi(): Promise<ApiResult<AgentHealthStatus[]>> {
  const res = await fetchJsonWithTimeout<AgentHealthStatus[]>('/api/agents/health');
  if (!res.ok) {
    return {
      data: [],
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: Array.isArray(res.data) ? res.data : [],
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function checkStaleAgentsApi(): Promise<
  ApiResult<{
    checked_at: string;
    total_agents: number;
    newly_offline_alerts: number;
    agents: AgentHealthStatus[];
  } | null>
> {
  const res = await fetchJsonWithTimeout<{
    checked_at: string;
    total_agents: number;
    newly_offline_alerts: number;
    agents: AgentHealthStatus[];
  }>('/api/agents/check-stale', {
    method: 'POST',
    body: JSON.stringify({}),
  });
  if (!res.ok) {
    return {
      data: null,
      dataOrigin: 'backend',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function fetchFileCapturesApi(limit = 50): Promise<ApiResult<FileCaptureRecord[]>> {
  const res = await fetchJsonWithTimeout<FileCaptureRecord[]>(
    `/api/files/captures?limit=${encodeURIComponent(String(limit))}`
  );
  if (!res.ok) {
    return {
      data: [],
      dataOrigin: 'none',
      connectionState: res.status !== undefined ? 'connected' : 'disconnected',
      statusCode: res.status,
      error: res.error,
    };
  }
  return {
    data: Array.isArray(res.data) ? res.data : [],
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export interface LiveStreamMessage {
  type: string;
  data?: Record<string, unknown>;
}

export interface LiveStreamOptions {
  onStateChange?: (state: StreamConnectionState) => void;
  onUnauthorized?: () => void;
  onForbidden?: () => void;
  maxBackoffMs?: number;
  initialRetryDelayMs?: number;
}

/**
 * Subscribe to FastAPI GET /api/stream (SSE) using fetch + Authorization Bearer header
 * so session tokens are never leaked in query strings. Reports explicit 5-state lifecycle:
 * 'connected' | 'reconnecting' | 'polling' | 'forbidden' | 'disconnected'.
 */
export function subscribeToLiveEvents(
  onEvent: (msg: LiveStreamMessage) => void,
  onStatusChange?: (connected: boolean) => void,
  options?: LiveStreamOptions
): () => void {
  const emitState = (state: StreamConnectionState) => {
    options?.onStateChange?.(state);
    onStatusChange?.(state === 'connected');
  };

  const baseUrl = getApiBaseUrl();
  if (!baseUrl) {
    emitState('disconnected');
    return () => {};
  }

  let closed = false;
  let controller: AbortController | null = null;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  const initialDelay = options?.initialRetryDelayMs ?? 2000;
  const maxBackoff = options?.maxBackoffMs ?? 15000;
  let retryDelayMs = initialDelay;
  let consecutiveFailures = 0;

  const scheduleReconnect = () => {
    if (closed) return;
    consecutiveFailures += 1;
    // After 3 consecutive failures, report polling fallback while continuing gentle retry
    emitState(consecutiveFailures >= 3 ? 'polling' : 'reconnecting');
    const delay = consecutiveFailures >= 3 ? Math.max(maxBackoff, 15000) : retryDelayMs;
    retryTimer = setTimeout(() => {
      retryTimer = null;
      void connect();
    }, delay);
    retryDelayMs = Math.min(retryDelayMs * 2, maxBackoff);
  };

  const connect = async () => {
    if (closed) return;
    if (controller) {
      controller.abort();
    }
    const localController = new AbortController();
    controller = localController;
    const headers: Record<string, string> = { Accept: 'text/event-stream' };
    const session = getAuthSession();
    if (session?.token) {
      headers.Authorization = `Bearer ${session.token}`;
    }

    try {
      const response = await fetch(`${baseUrl}/api/stream`, {
        method: 'GET',
        headers,
        signal: localController.signal,
        cache: 'no-store',
      });
      if (closed || controller !== localController) return;

      if (response.status === 401) {
        emitState('polling');
        options?.onUnauthorized?.();
        return;
      }
      if (response.status === 403) {
        // Explicit access denied â€” do not silently treat as unsupported SSE.
        emitState('forbidden');
        options?.onForbidden?.();
        return;
      }
      if (response.status === 404 || response.status === 405) {
        // Endpoint unsupported; fall back to polling cleanly without retry spam.
        emitState('polling');
        return;
      }
      if (!response.ok || !response.body) {
        throw new Error(`HTTP ${response.status}`);
      }

      consecutiveFailures = 0;
      retryDelayMs = initialDelay;
      emitState('connected');

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (!closed && controller === localController) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const chunks = buffer.split('\n\n');
        buffer = chunks.pop() ?? '';
        for (const chunk of chunks) {
          for (const line of chunk.split('\n')) {
            if (!line.startsWith('data:')) continue;
            const jsonText = line.slice(5).trim();
            if (!jsonText) continue;
            try {
              const parsed = JSON.parse(jsonText) as LiveStreamMessage;
              if (parsed && typeof parsed.type === 'string') {
                onEvent(parsed);
              }
            } catch {
              // Ignore malformed heartbeat/data chunks safely
            }
          }
        }
      }
    } catch {
      if (closed || controller !== localController) return;
    }

    if (!closed && controller === localController) {
      scheduleReconnect();
    }
  };

  void connect();

  return () => {
    closed = true;
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
    if (controller) {
      controller.abort();
      controller = null;
    }
    emitState('disconnected');
  };
}




async function rfFetchJson<T>(
  path: string,
  init: RequestInit = {}
): Promise<{ ok: boolean; status?: number; data: T | null; error?: string }> {
  const baseUrl = getApiBaseUrl();
  if (!baseUrl) return { ok: false, data: null, error: 'Backend URL not configured.' };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const session = getAuthSession();
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(init.headers as Record<string, string> | undefined),
    };
    if (session?.token) headers.Authorization = `Bearer ${session.token}`;
    const response = await fetch(`${baseUrl.replace(/\/+$/, '')}${path}`, {
      ...init,
      headers,
      signal: controller.signal,
    });
    const body = await response.json().catch(() => null);
    if (!response.ok) {
      const msg =
        body?.error?.message ||
        body?.detail?.error?.message ||
        body?.detail?.message ||
        (typeof body?.detail === 'string' ? body.detail : null) ||
        body?.message ||
        `HTTP ${response.status}`;
      return { ok: false, status: response.status, data: body as T | null, error: String(msg) };
    }
    return { ok: true, status: response.status, data: body as T };
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: err instanceof Error && err.name === 'AbortError' ? 'Request timed out.' : 'Network error.',
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchRestrictedFoldersApi(): Promise<ApiResult<RestrictedFolder[]>> {
  const res = await rfFetchJson<RestrictedFolder[]>('/api/restricted-folders');
  if (!res.ok) {
    return { data: [], dataOrigin: 'none', connectionState: res.status !== undefined ? 'connected' : 'disconnected', statusCode: res.status, error: res.error };
  }
  return { data: Array.isArray(res.data) ? res.data : [], dataOrigin: 'backend', connectionState: 'connected', statusCode: res.status };
}

export async function createRestrictedFolderApi(payload: {
  name: string;
  folder_path: string;
  description?: string;
  password: string;
  write_password?: string;
  severity_on_fail: 'medium' | 'high' | 'critical';
  notify_phone: boolean;
}): Promise<ApiResult<RestrictedFolder | null>> {
  const res = await rfFetchJson<RestrictedFolder>('/api/restricted-folders', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    return { data: null, dataOrigin: 'none', connectionState: res.status !== undefined ? 'connected' : 'disconnected', statusCode: res.status, error: res.error ?? 'Failed to create restricted folder.' };
  }
  return { data: res.data, dataOrigin: 'backend', connectionState: 'connected', statusCode: res.status };
}

export async function updateRestrictedFolderWritePasswordApi(
  folderId: string,
  writePassword: string | null
): Promise<ApiResult<RestrictedFolder | null>> {
  const res = await rfFetchJson<RestrictedFolder>(`/api/restricted-folders/${encodeURIComponent(folderId)}/write-password`, {
    method: 'PATCH',
    body: JSON.stringify({ write_password: writePassword }),
  });
  if (!res.ok) {
    return { data: null, dataOrigin: 'none', connectionState: res.status !== undefined ? 'connected' : 'disconnected', statusCode: res.status, error: res.error ?? 'Failed to update write password.' };
  }
  return { data: res.data, dataOrigin: 'backend', connectionState: 'connected', statusCode: res.status };
}

export async function deleteRestrictedFolderApi(folderId: string): Promise<ApiResult<{ deleted: boolean } | null>> {
  const res = await rfFetchJson<{ deleted: boolean }>(`/api/restricted-folders/${encodeURIComponent(folderId)}`, { method: 'DELETE' });
  if (!res.ok) {
    return { data: null, dataOrigin: 'none', connectionState: res.status !== undefined ? 'connected' : 'disconnected', statusCode: res.status, error: res.error ?? 'Failed to remove restricted folder.' };
  }
  return { data: res.data ?? { deleted: true }, dataOrigin: 'backend', connectionState: 'connected', statusCode: res.status };
}

export async function fetchRestrictedFolderHistoryApi(): Promise<ApiResult<RestrictedFolderHistoryEntry[]>> {
  const res = await rfFetchJson<RestrictedFolderHistoryEntry[]>('/api/restricted-folders/history?limit=150');
  if (!res.ok) {
    return { data: [], dataOrigin: 'none', connectionState: res.status !== undefined ? 'connected' : 'disconnected', statusCode: res.status, error: res.error };
  }
  return { data: Array.isArray(res.data) ? res.data : [], dataOrigin: 'backend', connectionState: 'connected', statusCode: res.status };
}

export async function unlockRestrictedFolderApi(
  folderId: string,
  password: string,
  actor?: string,
  scope: 'view' | 'write' = 'view'
): Promise<ApiResult<RestrictedFolderUnlockResult | null>> {
  const res = await rfFetchJson<{
    granted?: boolean;
    access_id?: string;
    message?: string;
    alert?: Record<string, unknown> | null;
    notification_summary?: string | null;
    accessed_at?: string;
  }>(`/api/restricted-folders/${encodeURIComponent(folderId)}/unlock`, {
    method: 'POST',
    body: JSON.stringify({ password, actor, scope }),
  });
  const body = res.data;
  if (res.status === 401 && body && body.granted === false) {
    const normalizedAlert = body.alert ? normalizeAlertFromApi(body.alert, 0) : null;
    return {
      data: {
        granted: false,
        access_id: body.access_id,
        message: body.message ?? 'Wrong password! Security alert triggered immediately.',
        alert: normalizedAlert,
        notification_summary: body.notification_summary ?? null,
        accessed_at: body.accessed_at,
      },
      dataOrigin: 'backend',
      connectionState: 'connected',
      statusCode: 401,
    };
  }
  if (!res.ok) {
    return { data: null, dataOrigin: 'none', connectionState: res.status !== undefined ? 'connected' : 'disconnected', statusCode: res.status, error: res.error ?? 'Failed to verify password.' };
  }
  return {
    data: {
      granted: Boolean(body?.granted),
      access_id: body?.access_id,
      message: body?.message ?? 'Access granted.',
      alert: null,
      notification_summary: null,
      accessed_at: body?.accessed_at,
    },
    dataOrigin: 'backend',
    connectionState: 'connected',
    statusCode: res.status,
  };
}

export async function fetchNotificationStatusApi(): Promise<ApiResult<NotificationChannelStatus | null>> {
  const res = await rfFetchJson<NotificationChannelStatus>('/api/notifications/status');
  if (!res.ok) {
    return { data: null, dataOrigin: 'none', connectionState: res.status !== undefined ? 'connected' : 'disconnected', statusCode: res.status, error: res.error };
  }
  return { data: res.data, dataOrigin: 'backend', connectionState: 'connected', statusCode: res.status };
}

export async function sendTestNotificationApi(message?: string): Promise<ApiResult<{ summary: string; any_sent: boolean } | null>> {
  const res = await rfFetchJson<{ summary: string; any_sent: boolean }>('/api/notifications/test', {
    method: 'POST',
    body: JSON.stringify(message ? { message } : {}),
  });
  if (!res.ok) {
    return { data: null, dataOrigin: 'none', connectionState: res.status !== undefined ? 'connected' : 'disconnected', statusCode: res.status, error: res.error ?? 'Failed to send test notification.' };
  }
  return { data: res.data, dataOrigin: 'backend', connectionState: 'connected', statusCode: res.status };
}
