export type NavSection =
  | 'dashboard'
  | 'threat-detection'
  | 'incidents'
  | 'ai-investigation'
  | 'response-queue'
  | 'restricted-folders'
  | 'log-management'
  | 'performance'
  | 'audit-trail'
  | 'settings';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type AlertTab = 'all' | 'review' | 'suppressed';

export type IncidentStatus = 'open' | 'investigating' | 'pending' | 'resolved';

export type DataOrigin = 'backend' | 'sample' | 'none';

export type BackendConnectionState = 'connected' | 'disconnected' | 'unavailable';

export type TimeRangeFilter = '1h' | '24h' | '7d';

/**
 * Common TrailGuard Security Event contract shared with Python/FastAPI backend.
 */
export interface SecurityEvent {
  event_id: string;
  timestamp: string;
  host: string;
  source_tool: string;
  event_type: string;
  severity: Severity;
  description: string;
  raw_reference: string;
}

/**
 * Normalized Alert model extending the common SecurityEvent schema with UI triage fields.
 */
export interface Alert extends SecurityEvent {
  id: string;
  alert_id?: string;
  relativeTime: string;
  streamSeq: string;
  title: string;
  tag: string;
  hostKey: string;
  sourceTool: string;
  sourceKey: string;
  sourceDetail: string;
  anomalyScore: number;
  hasAnomalyScore?: boolean;
  anomalyLabel: string;
  modelVersion?: string | null;
  investigationStatus?: string | null;
  aiExplanation?: string | null;
  recommendedSteps?: string[] | null;
  tabCategory: AlertTab;
  status: 'active' | 'triaged' | 'false_positive' | 'proposal_staged';
  apiStatus?: string;
  hasHost?: boolean;
  hasSourceTool?: boolean;
  hasRawReference?: boolean;
  isSimulated: boolean;
  dataOrigin: DataOrigin;
  attributes: {
    ref: string;
    originIp: string;
    userTarget: string;
    targetProcess: string;
    spawnedChild: string;
    sessionTty: string;
    geoLocation: string;
    sha256: string;
  };
  mitre: Array<{
    id: string;
    tactic: string;
    technique: string;
    detail: string;
  }>;
  rawPayload: Record<string, unknown>;
}

/** Alias preserved for backward compatibility with existing views */
export type AlertEvent = Alert;

export interface TimelineStep {
  time: string;
  title: string;
  badge: string;
  severity: Severity | 'primary' | 'secondary';
  description: string;
  timestampMs?: number | null;
}

export interface IncidentNote {
  id?: string;
  content: string;
  author?: string | null;
  timestamp?: string | null;
  rawTimestamp?: string | null;
}

export interface CorrelatedSignal {
  eventId: string;
  timestamp: string;
  host: string;
  sourceTool: string;
  sourceColor: 'secondary' | 'primary' | 'critical';
  classification: string;
  severity: 'CRIT' | 'HIGH' | 'MED' | 'LOW';
  rawReference?: string;
}

export interface Incident {
  id: string;
  incident_id: string;
  title: string;
  shortTitle: string;
  priority: 'CRITICAL P1' | 'HIGH P2' | 'MEDIUM P3' | 'LOW P4';
  severity: Severity;
  status: IncidentStatus;
  statusLabel: string;
  timestamp: string;
  updatedAt?: string | null;
  description: string;
  timeLabel: string;
  slaCountdown?: string;
  primaryHost: string;
  hasPrimaryHost?: boolean;
  tierBadge?: string;
  signalSummary: string;
  assignee: string;
  hasAssignee?: boolean;
  assigneeInitials: string;
  assigneeType: 'sa' | 'unassigned' | 'mk' | 'automation';
  footerRight: string;
  openedAt: string;
  blastRadiusLabel: string;
  tactics: string[];
  vectors: string[];
  isSampleData?: boolean;
  dataOrigin?: DataOrigin;
  investigationStatus?: string | null;
  hasInvestigationStatus?: boolean;
  anomalyScore?: number | null;
  hasAnomalyScore?: boolean;
  hasTimeline?: boolean;
  notes?: IncidentNote[];
  hasNotes?: boolean;
  notesSupported?: boolean;
  hasRecommendation?: boolean;
  scope: {
    primaryTarget: string;
    primaryTargetSub: string;
    sourceOrigin: string;
    sourceOriginSub: string;
    detectedTactic: string;
    detectedTacticSub: string;
    aiConfidence: string;
    aiEngine: string;
  };
  timeline: TimelineStep[];
  signals: CorrelatedSignal[];
  playbookName: string;
  isolateTarget: string;
  recommendation: string;
  linkedAlertId: string | null;
  rawPayload?: Record<string, unknown>;
}

export interface DashboardMetrics {
  total_events: number;
  total_alerts: number;
  critical_alerts: number;
  high_alerts: number;
  medium_alerts: number;
  low_alerts: number;
  totalEvents: number;
  totalAlerts: number;
  severityCounts: Record<Severity, number>;
  activeIncidents: number;
  resolvedIncidents: number;
  total_incidents?: number;
  anomaliesScored: number;
  suppressedCount: number;
  suppressionRatePct: string;
  meanTimeToTriage: string;
  dataOrigin: DataOrigin;
  timeRange: TimeRangeFilter;
  lastUpdated: string;
  timelineSeries: Array<{
    x: number;
    y: number;
    label: string;
    count: number;
    rate: string;
    isSpike?: boolean;
  }>;
  donutSegments: Array<{
    severity: Severity;
    label: string;
    count: number;
    pct: string;
    dashOffset: number;
  }>;
}

export interface EndpointCapabilityStatus {
  endpoint: string;
  method: string;
  category: 'core' | 'telemetry' | 'operations' | 'ml_ai' | 'soar';
  status: BackendConnectionState;
  detail: string;
  lastSync?: string | null;
}

export interface SystemStatus {
  service_name: string;
  connection_status: BackendConnectionState;
  last_updated: string;
  lastSuccessfulSync?: string | null;
  database?: string;
  connectionState: BackendConnectionState;
  apiBaseUrl: string;
  latencyMs: number | null;
  dataOrigin: DataOrigin;
  message: string;
  error?: string | null;
  lastChecked: string;
  tools: Array<{
    name: string;
    status: BackendConnectionState;
    detail: string;
  }>;
  endpoints?: EndpointCapabilityStatus[];
  ml?: {
    model_version: string;
    is_provisional: boolean;
    training_samples: number;
  };
  ai?: {
    configured: boolean;
    provider: string;
    model: string;
  };
  auth?: {
    configured: boolean;
    persistent_secret: boolean;
  };
}

export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface AuthUser {
  user_id: string;
  username: string;
  role: UserRole;
  display_name: string;
  created_at?: string;
}

export interface AuthSession {
  token: string;
  user: AuthUser;
}

export interface AuthStatus {
  has_users: boolean;
  user_count: number;
  bootstrap_required: boolean;
  persistent_secret: boolean;
  read_auth_required: boolean;
  ingest_token_required: boolean;
}

export type InvestigationAnalysisState =
  | 'completed'
  | 'pending'
  | 'unavailable'
  | 'error';

export interface ThreatAnalysis {
  eventId: string;
  alertId?: string | null;
  timestamp?: string | null;
  host: string;
  sourceTool?: string | null;
  eventType?: string | null;
  description?: string | null;
  rawReference?: string | null;
  vpc: string;
  severity: Severity;
  triageStatus: 'UNCONFIRMED TRIAGE' | 'CONFIRMED THREAT' | 'ESCALATED TIER 2' | 'FALSE POSITIVE';
  triageStage: string;
  investigationStatus?: string | null;
  analysisState?: InvestigationAnalysisState;
  hasAnomalyScore?: boolean;
  anomalyScore?: number | null;
  mlScoreLabel?: string | null;
  deviationScore: number;
  deviationSummary: string;
  hypothesisTitle: string;
  confidenceWeight: string;
  correlatedSensors: string;
  isAiGenerated: boolean;
  aiProvider?: string | null;
  providerStatus?: string | null;
  detectionRules?: string[] | null;
  correlatedEventIds?: string[] | null;
  dataOrigin: DataOrigin;
  modelName: string;
  modelVersion?: string | null;
  analysisConfidence: number | null;
  generatedAgo: string;
  tokensUsed: number | null;
  narrativeParagraphs: string[];
  recommendedSteps?: string[] | null;
  playbookActions: Array<{
    icon: string;
    title: string;
    detail: string;
    accent: 'primary' | 'secondary';
  }>;
  telemetryRows: Array<{
    eventId: string;
    timestamp: string;
    host: string;
    sourceTool: string;
    severity: 'CRIT' | 'HIGH' | 'MED' | 'LOW';
    rawRef: string;
    highlight?: boolean;
  }>;
  blastRadiusNodes?: {
    originIp: string;
    originMeta: string;
    vector1Label: string;
    compromisedHost: string;
    compromisedMeta: string;
    vector2Label: string;
    targetEndpoint: string;
    targetStatus: string;
  } | null;
  mitrePhases: Array<{
    phase: string;
    code: string;
    title: string;
    detail: string;
    color: 'secondary' | 'high' | 'critical';
  }>;
  statusCode?: number;
  errorCode?: string;
  errorMessage?: string;
}

/** Alias preserved for backward compatibility */
export type InvestigationDossier = ThreatAnalysis;

export interface ResponseQueueItem {
  id: string;
  action: string;
  target: string;
  sourceRef: string;
  requestedBy: string;
  timestamp: string;
  risk: 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'PENDING BACKEND SOAR' | 'APPROVED DRY-RUN' | 'EXECUTED' | 'REJECTED';
  executionMode?: string;
  reviewedBy?: string | null;
  reviewNote?: string | null;
  dataOrigin?: DataOrigin;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  target: string;
  outcome: 'SUCCESS' | 'QUEUED' | 'FLAGGED';
  hash: string;
  dataOrigin?: DataOrigin;
}

export interface ToastNotice {
  id: string;
  message: string;
  tone: 'primary' | 'warning' | 'critical' | 'info';
}

export interface RestrictedFolder {
  folder_id: string;
  name: string;
  folder_path: string;
  description?: string | null;
  severity_on_fail: 'medium' | 'high' | 'critical';
  notify_phone: boolean;
  has_separate_write_password?: boolean;
  created_by: string;
  created_at: string;
  granted_count: number;
  denied_count: number;
  last_outcome?: 'GRANTED' | 'DENIED' | null;
  last_accessed_at?: string | null;
}

export interface RestrictedFolderHistoryEntry {
  access_id: string;
  folder_id: string;
  folder_name: string;
  actor: string;
  source_ip?: string | null;
  outcome: 'GRANTED' | 'DENIED';
  alert_id?: string | null;
  notification_summary?: string | null;
  accessed_at: string;
}

export interface NotificationChannelStatus {
  gmail: {
    configured: boolean;
    recipient?: string | null;
  };
  whatsapp: {
    configured: boolean;
    provider?: string | null;
    recipient?: string | null;
  };
}

export interface RestrictedFolderUnlockResult {
  granted: boolean;
  access_id?: string;
  message: string;
  alert?: Alert | null;
  notification_summary?: string | null;
  accessed_at?: string;
}

