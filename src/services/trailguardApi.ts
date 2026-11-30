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
import { computeDashboardMetrics } from '../utils/socAnalytics';

export interface ApiResult<T> {
  data: T;
  dataOrigin: DataOrigin;
  connectionState: BackendConnectionState;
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

async function fetchJsonWithTimeout<T>(
  path: string,
  options: RequestInit = {},
  timeoutMs = 2500
): Promise<{ ok: true; data: T; latencyMs: number } | { ok: false; error: string }> {
  const baseUrl = getApiBaseUrl();
  if (!baseUrl) {
    return { ok: false, error: 'VITE_API_BASE_URL is not configured.' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = performance.now();

  try {
    const response = await fetch(`${baseUrl}${path}`, {
      ...options,
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
    });
    const latencyMs = Math.round(performance.now() - start);
    if (!response.ok) {
      return {
        ok: false,
        error: `Backend responded with HTTP ${response.status} ${response.statusText}`,
      };
    }
    const data = (await response.json()) as T;
    return { ok: true, data, latencyMs };
  } catch (err) {
    const message =
      err instanceof Error
        ? err.name === 'AbortError'
          ? 'Backend health check timed out after 2.5s.'
          : err.message
        : 'Unable to reach FastAPI backend.';
    return { ok: false, error: message };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkHealth(): Promise<SystemStatus> {
  const baseUrl = getApiBaseUrl();
  const checkedAt = new Date().toISOString().slice(11, 19) + ' UTC';

  if (!baseUrl) {
    return {
      connectionState: 'disconnected',
      apiBaseUrl: 'Not configured (Demo fallback active)',
      latencyMs: null,
      dataOrigin: 'sample',
      message:
        'FastAPI backend disconnected (VITE_API_BASE_URL not configured). Using labelled demo/sample data — not live security detections.',
      lastChecked: checkedAt,
      tools: [
        { name: 'FastAPI Core API', status: 'disconnected', detail: 'No VITE_API_BASE_URL set' },
        { name: 'Telemetry Ingestor', status: 'unavailable', detail: 'Demo dataset active (not live)' },
        { name: 'AI Investigation Engine', status: 'unavailable', detail: 'Demo synthesis active' },
        { name: 'SOAR Execution Bridge', status: 'unavailable', detail: 'Dry-run proposals staged locally' },
      ],
    };
  }

  const res = await fetchJsonWithTimeout<{ status?: string; services?: Record<string, string> }>(
    '/health'
  );

  if (!res.ok) {
    return {
      connectionState: 'disconnected',
      apiBaseUrl: baseUrl,
      latencyMs: null,
      dataOrigin: 'sample',
      message: `FastAPI backend disconnected (${res.error}). Using labelled demo/sample data — not live security detections.`,
      lastChecked: checkedAt,
      tools: [
        { name: 'FastAPI Core API', status: 'disconnected', detail: res.error },
        { name: 'Telemetry Ingestor', status: 'unavailable', detail: 'Demo dataset active (not live)' },
        { name: 'AI Investigation Engine', status: 'unavailable', detail: 'Demo synthesis active' },
        { name: 'SOAR Execution Bridge', status: 'unavailable', detail: 'Backend unreachable' },
      ],
    };
  }

  return {
    connectionState: 'connected',
    apiBaseUrl: baseUrl,
    latencyMs: res.latencyMs,
    dataOrigin: 'backend',
    message: `Connected to FastAPI backend at ${baseUrl} (${res.latencyMs}ms).`,
    lastChecked: checkedAt,
    tools: [
      { name: 'FastAPI Core API', status: 'connected', detail: `HTTP 200 · ${res.latencyMs}ms` },
      { name: 'Telemetry Ingestor', status: 'connected', detail: 'Streaming via /api/alerts' },
      { name: 'AI Investigation Engine', status: 'connected', detail: 'Ready at /api/events/{id}/analyze' },
      { name: 'SOAR Execution Bridge', status: 'disconnected', detail: 'Requires backend confirmation' },
    ],
  };
}

export async function fetchAlerts(): Promise<ApiResult<Alert[]>> {
  const res = await fetchJsonWithTimeout<Alert[]>('/api/alerts');
  if (!res.ok) {
    return {
      data: INITIAL_ALERTS,
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      error: res.error,
    };
  }
  return {
    data: res.data.map((a) => ({ ...a, dataOrigin: 'backend' })),
    dataOrigin: 'backend',
    connectionState: 'connected',
  };
}

export async function fetchIncidents(): Promise<ApiResult<Incident[]>> {
  const res = await fetchJsonWithTimeout<Incident[]>('/api/incidents');
  if (!res.ok) {
    return {
      data: INITIAL_INCIDENTS,
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      error: res.error,
    };
  }
  return {
    data: res.data.map((inc) => ({ ...inc, dataOrigin: 'backend', isSampleData: false })),
    dataOrigin: 'backend',
    connectionState: 'connected',
  };
}

export async function fetchMetrics(
  fallbackAlerts: Alert[],
  fallbackIncidents: Incident[],
  timeRange: TimeRangeFilter
): Promise<ApiResult<DashboardMetrics>> {
  const res = await fetchJsonWithTimeout<DashboardMetrics>(`/api/metrics?range=${timeRange}`);
  if (!res.ok) {
    return {
      data: computeDashboardMetrics(fallbackAlerts, fallbackIncidents, timeRange, 'sample'),
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      error: res.error,
    };
  }
  return {
    data: { ...res.data, dataOrigin: 'backend' },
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
      connectionState: 'disconnected',
      error: res.error,
    };
  }
  return {
    data: res.data,
    dataOrigin: 'backend',
    connectionState: 'connected',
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
