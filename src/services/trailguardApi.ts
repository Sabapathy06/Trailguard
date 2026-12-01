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
        { name: 'Telemetry Ingestor', status: 'unavailable', detail: 'Demo dataset active (not live)' },
        { name: 'AI Investigation Engine', status: 'unavailable', detail: 'Demo synthesis active' },
        { name: 'SOAR Execution Bridge', status: 'unavailable', detail: 'Dry-run proposals staged locally' },
      ],
    };
  }

  const res = await fetchJsonWithTimeout<{
    status?: string;
    service_name?: string;
    connection_status?: BackendConnectionState;
    last_updated?: string;
    services?: Record<string, string>;
  }>('/health');

  if (!res.ok) {
    return {
      service_name: 'TrailGuard FastAPI Backend',
      connection_status: 'disconnected',
      last_updated: isoTimestamp,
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

  const serviceName = res.data?.service_name || 'TrailGuard FastAPI Backend';
  const lastUpdated = res.data?.last_updated || isoTimestamp;

  return {
    service_name: serviceName,
    connection_status: 'connected',
    last_updated: lastUpdated,
    connectionState: 'connected',
    apiBaseUrl: baseUrl,
    latencyMs: res.latencyMs,
    dataOrigin: 'backend',
    message: `Connected to ${serviceName} at ${baseUrl} (${res.latencyMs}ms).`,
    lastChecked: checkedAt,
    tools: [
      { name: 'FastAPI Core API', status: 'connected', detail: `HTTP 200 · ${res.latencyMs}ms` },
      { name: 'Telemetry Ingestor', status: 'connected', detail: 'Streaming via /api/alerts' },
      { name: 'AI Investigation Engine', status: 'connected', detail: 'Ready at /api/events/{id}/analyze' },
      { name: 'SOAR Execution Bridge', status: 'disconnected', detail: 'Requires backend confirmation' },
    ],
  };
}

function normalizeSeverity(val: unknown): Alert['severity'] {
  const s = String(val ?? 'medium').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') {
    return s;
  }
  return 'medium';
}

function normalizeIncidentStatus(val: unknown): Incident['status'] {
  const s = String(val ?? 'open').toLowerCase();
  if (s === 'open' || s === 'investigating' || s === 'pending' || s === 'resolved') {
    return s;
  }
  return 'open';
}

export function normalizeAlertFromApi(
  raw: Partial<Alert> & Partial<SecurityEvent>,
  index = 0
): Alert {
  const eventId = raw.event_id || raw.id || `EVT-API-${index + 1}`;
  const severity = normalizeSeverity(raw.severity);
  const host = raw.host || 'unknown-host';
  const sourceTool = raw.source_tool || raw.sourceTool || 'FastAPI Sensor';
  const eventType = raw.event_type || raw.title || 'Security Event';
  const timestamp = raw.timestamp || new Date().toISOString().slice(0, 19).replace('T', ' ');
  const description = raw.description || `${eventType} detected on ${host}`;
  const rawReference = raw.raw_reference || raw.attributes?.ref || `ref:${eventId.toLowerCase()}`;
  const sourceLower = sourceTool.toLowerCase();
  const inferredSourceKey =
    raw.sourceKey ||
    (sourceLower.includes('zeek')
      ? 'zeek'
      : sourceLower.includes('suricata')
        ? 'suricata'
        : sourceLower.includes('falco') || sourceLower.includes('crowdstrike') || sourceLower.includes('edr')
          ? 'edr'
          : sourceLower.includes('okta') || sourceLower.includes('iam')
            ? 'auth'
            : 'auditd');

  return {
    id: raw.id || eventId,
    event_id: eventId,
    timestamp,
    host,
    source_tool: sourceTool,
    event_type: eventType,
    severity,
    description,
    raw_reference: rawReference,
    relativeTime: raw.relativeTime || 'Live',
    streamSeq: raw.streamSeq || `#${50000 + index}`,
    title: raw.title || eventType,
    tag: raw.tag || sourceTool,
    hostKey: raw.hostKey || host.split('.')[0] || host,
    sourceTool,
    sourceKey: inferredSourceKey,
    sourceDetail: raw.sourceDetail || `${sourceTool} · live`,
    anomalyScore:
      typeof raw.anomalyScore === 'number'
        ? raw.anomalyScore
        : severity === 'critical'
          ? 92
          : severity === 'high'
            ? 81
            : severity === 'medium'
              ? 64
              : 24,
    anomalyLabel:
      raw.anomalyLabel ||
      (severity === 'critical'
        ? 'High Deviation'
        : severity === 'high'
          ? 'Elevated'
          : 'Baseline'),
    tabCategory: raw.tabCategory || (severity === 'critical' || severity === 'high' ? 'review' : 'all'),
    status: raw.status || 'active',
    isSimulated: Boolean(raw.isSimulated),
    dataOrigin: 'backend',
    attributes: raw.attributes || {
      ref: rawReference,
      originIp: 'Pending enrichment',
      userTarget: 'Pending enrichment',
      targetProcess: 'Pending enrichment',
      spawnedChild: 'Pending enrichment',
      sessionTty: 'N/A',
      geoLocation: 'Backend Telemetry',
      sha256: 'Pending hash',
    },
    mitre: Array.isArray(raw.mitre) ? raw.mitre : [],
    rawPayload: raw.rawPayload || (raw as Record<string, unknown>),
  };
}

export function normalizeIncidentFromApi(raw: Partial<Incident>, index = 0): Incident {
  const incidentId = raw.incident_id || raw.id || `INC-API-${index + 1}`;
  const severity = normalizeSeverity(raw.severity);
  const status = normalizeIncidentStatus(raw.status);
  const timestamp = raw.timestamp || raw.openedAt || new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
  const title = raw.title || `${incidentId}: Security Incident`;
  const shortTitle = raw.shortTitle || title.replace(/^INC-[^:]+:\s*/i, '');
  const description = raw.description || raw.signalSummary || 'Correlated incident ingested from FastAPI backend.';
  const primaryHost = raw.primaryHost || 'Pending host attribution';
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
    timeLabel: raw.timeLabel || timestamp,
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
    tactics: Array.isArray(raw.tactics) && raw.tactics.length > 0 ? raw.tactics : ['Pending MITRE Triage'],
    vectors: Array.isArray(raw.vectors) ? raw.vectors : [],
    isSampleData: false,
    dataOrigin: 'backend',
    scope: raw.scope || {
      primaryTarget: primaryHost,
      primaryTargetSub: 'FastAPI Telemetry Target',
      sourceOrigin: 'FastAPI Correlation',
      sourceOriginSub: 'Backend Sensor Feed',
      detectedTactic: 'Pending Classification',
      detectedTacticSub: shortTitle,
      aiConfidence: 'Pending',
      aiEngine: 'TrailGuard FastAPI Backend',
    },
    timeline: Array.isArray(raw.timeline) ? raw.timeline : [],
    signals: Array.isArray(raw.signals) ? raw.signals : [],
    playbookName: raw.playbookName || 'Stage Triage Playbook Proposal',
    isolateTarget: raw.isolateTarget || `Stage ${primaryHost} Isolation`,
    recommendation:
      raw.recommendation ||
      'Review correlated backend telemetry events before staging containment actions.',
    linkedAlertId: raw.linkedAlertId || 'EVT-92810-TG',
  };
}

export function normalizeMetricsFromApi(
  raw: Partial<DashboardMetrics>,
  fallbackAlerts: Alert[],
  fallbackIncidents: Incident[],
  timeRange: TimeRangeFilter
): DashboardMetrics {
  const base = computeDashboardMetrics(fallbackAlerts, fallbackIncidents, timeRange, 'backend');

  const critical =
    typeof raw.critical_alerts === 'number'
      ? raw.critical_alerts
      : typeof raw.severityCounts?.critical === 'number'
        ? raw.severityCounts.critical
        : base.critical_alerts;
  const high =
    typeof raw.high_alerts === 'number'
      ? raw.high_alerts
      : typeof raw.severityCounts?.high === 'number'
        ? raw.severityCounts.high
        : base.high_alerts;
  const medium =
    typeof raw.medium_alerts === 'number'
      ? raw.medium_alerts
      : typeof raw.severityCounts?.medium === 'number'
        ? raw.severityCounts.medium
        : base.medium_alerts;
  const low =
    typeof raw.low_alerts === 'number'
      ? raw.low_alerts
      : typeof raw.severityCounts?.low === 'number'
        ? raw.severityCounts.low
        : base.low_alerts;

  const totalAlerts =
    typeof raw.total_alerts === 'number'
      ? raw.total_alerts
      : typeof raw.totalAlerts === 'number'
        ? raw.totalAlerts
        : critical + high + medium + low || base.total_alerts;
  const totalEvents =
    typeof raw.total_events === 'number'
      ? raw.total_events
      : typeof raw.totalEvents === 'number'
        ? raw.totalEvents
        : totalAlerts;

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
    donutSegments: Array.isArray(raw.donutSegments) && raw.donutSegments.length > 0 ? raw.donutSegments : computedDonut,
    timelineSeries:
      Array.isArray(raw.timelineSeries) && raw.timelineSeries.length > 0
        ? raw.timelineSeries
        : base.timelineSeries,
    dataOrigin: 'backend',
    timeRange,
  };
}

export async function fetchAlerts(): Promise<ApiResult<Alert[]>> {
  const res = await fetchJsonWithTimeout<Array<Partial<Alert> & Partial<SecurityEvent>>>('/api/alerts');
  if (!res.ok) {
    return {
      data: INITIAL_ALERTS,
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      error: res.error,
    };
  }
  const rows = Array.isArray(res.data) ? res.data : [];
  return {
    data: rows.map((a, idx) => normalizeAlertFromApi(a, idx)),
    dataOrigin: 'backend',
    connectionState: 'connected',
  };
}

export async function fetchIncidents(): Promise<ApiResult<Incident[]>> {
  const res = await fetchJsonWithTimeout<Array<Partial<Incident>>>('/api/incidents');
  if (!res.ok) {
    return {
      data: INITIAL_INCIDENTS,
      dataOrigin: 'sample',
      connectionState: 'disconnected',
      error: res.error,
    };
  }
  const rows = Array.isArray(res.data) ? res.data : [];
  return {
    data: rows.map((inc, idx) => normalizeIncidentFromApi(inc, idx)),
    dataOrigin: 'backend',
    connectionState: 'connected',
  };
}

export async function fetchMetrics(
  fallbackAlerts: Alert[],
  fallbackIncidents: Incident[],
  timeRange: TimeRangeFilter
): Promise<ApiResult<DashboardMetrics>> {
  const res = await fetchJsonWithTimeout<Partial<DashboardMetrics>>(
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
