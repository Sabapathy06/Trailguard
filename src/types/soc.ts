export type NavSection =
  | 'restricted-folders'
  | 'dashboard'
  | 'threat-detection'
  | 'incidents'
  | 'ai-investigation'
  | 'response-queue'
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

export type StreamConnectionState =
  | 'connected'
  | 'reconnecting'
  | 'polling'
  | 'forbidden'
  | 'disconnected';

export type CapabilityState =
  | 'operational'
  | 'degraded'
  | 'unavailable'
  | 'not_configured'
  | 'auth_required'
  | 'unknown';

export interface CapabilityStatusItem {
  id: string;
  label: string;
  state: CapabilityState;
  detail: string;
  category: 'core' | 'pipeline' | 'intelligence' | 'response' | 'realtime';
  configured?: boolean;
}

export interface RbacPermissions {
  isAuthenticated: boolean;
  role: UserRole | 'anonymous';
  canAnalystMutate: boolean;
  canAdminMutate: boolean;
  canApproveOrRejectSoar: boolean;
  canRollbackSoar: boolean;
  canTrainMl: boolean;
  canReadAudit: boolean;
  canReadSoar: boolean;
  canRunBenchmarks: boolean;
}

export interface SystemStatus {
  service_name: string;
  connection_status: BackendConnectionState;
  last_updated: string;
  lastSuccessfulSync?: string | null;
  database?: string;
  databaseBackend?: string;
  streamState?: StreamConnectionState;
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
  evidenceClaims?: Array<{
    statement: string;
    evidenceIds: string[];
    rejectedEvidenceIds: string[];
    verified: boolean;
  }>;
  promptInjectionDetected?: boolean;
  promptInjectionSignals?: string[];
  uncertainFlags?: string[];
}

export interface AttackScenario {
  id: string;
  title: string;
  description: string;
  mitre_stages: string[];
  event_count: number;
}

export interface BenchmarkModeMetrics {
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  alerts_generated: number;
  incidents_created: number;
  mttd_ms_per_event: number;
  estimated_analyst_minutes: number;
}

export interface BenchmarkReport {
  run_id: string;
  created_at: string;
  suite_name: string;
  is_measured_pipeline_run: boolean;
  total_events: number;
  malicious_events: number;
  benign_noise_events: number;
  rule_only_baseline: BenchmarkModeMetrics & { auto_actions_executed: number };
  trailguard_hybrid: BenchmarkModeMetrics & {
    alert_reduction_pct: number;
    mttr_tier1_auto_ms: number;
    tier1_auto_actions_executed: number;
    tier2_human_approvals_staged: number;
    estimated_effort_reduction_pct: number;
    recovery_time_note: string;
  };
  manual_triage_baseline: {
    assumption_note: string;
    estimated_analyst_minutes: number;
    estimated_minutes_saved: number;
  };
  adversarial_robustness: {
    prompt_injections_tested: number;
    prompt_injections_blocked: number;
    delimiter_escapes_blocked: number;
    misleading_benign_override_caught: number;
    missing_evidence_flagged: number;
    hallucinated_citations_rejected: number;
    citation_guard_passed: boolean;
    all_checks_passed: boolean;
  };
}

export interface SoarTierSummary {
  tier1_total_executed: number;
  tier2_pending_approvals: number;
  recent_tier1_actions: Array<{
    auto_id: string;
    event_id: string;
    action_type: string;
    target: string;
    detail: string;
    executed_at: string;
  }>;
  host_watchlists: Array<{
    host: string;
    logging_level: string;
    watch_status: string;
    tags: string[];
    reason: string;
    updated_at: string;
  }>;
}

/** Alias preserved for backward compatibility */
export type InvestigationDossier = ThreatAnalysis;

export interface SoarActiveResponseConfig {
  mode: 'dry_run' | 'live';
  wazuh_api_configured: boolean;
  default_agent_id_set: boolean;
  verify_ssl: boolean;
  supported_actions: string[];
  allowlist_counts: {
    ips: number;
    users: number;
    hosts: number;
  };
  allow_private_ip_block: boolean;
}

export interface AgentHealthStatus {
  host: string;
  agent_id: string | null;
  overall_status: 'online' | 'degraded' | 'offline';
  wazuh_status: string;
  suricata_status: string;
  forwarder_status: string;
  wifi_ip: string | null;
  os_version: string | null;
  last_seen_at: string;
  seconds_since_heartbeat: number;
  expected_interval_seconds: number;
  alerted_offline: boolean;
}

export interface FileCaptureRecord {
  capture_id: string;
  host: string;
  file_name: string;
  file_path: string;
  extension: string;
  size_bytes: number;
  sha256: string;
  magic_header: string | null;
  detected_type: string;
  entropy: number;
  risk_score: number;
  verdict: 'clean' | 'suspicious' | 'malicious';
  findings: string[];
  quarantined: boolean;
  quarantine_path: string | null;
  captured_by: string | null;
  captured_at: string;
  event_id: string | null;
  alert_id: string | null;
}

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
  actionKind?: string | null;
  executionDetail?: string | null;
  canRollback?: boolean;
  rolledBackAt?: string | null;
  rolledBackBy?: string | null;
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
    provider?: string | null;
    recipient?: string | null;
  };
  whatsapp: {
    configured: boolean;
    provider?: string | null;
    recipient?: string | null;
    recipient_count?: number;
  };
}

export interface RestrictedFolderUnlockResult {
  granted: boolean;
  access_id?: string;
  message: string;
  alert?: AlertEvent | null;
  notification_summary?: string | null;
  accessed_at?: string;
}
