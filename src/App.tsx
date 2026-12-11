import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AuthModal } from './components/AuthModal';
import { Sidebar } from './components/Sidebar';
import { TopHeader } from './components/TopHeader';
import {
  INITIAL_ALERTS,
  INITIAL_AUDIT_LOG,
  INITIAL_INCIDENTS,
  INITIAL_RESPONSE_QUEUE,
} from './data/mockSocData';
import {
  addIncidentNoteApi,
  analyzeEvent,
  approveSoarActionApi,
  bootstrapAdmin,
  checkHealth,
  clearAuthSession,
  createIncidentApi,
  createSoarProposalApi,
  fetchAlerts,
  fetchAuditLogsApi,
  fetchAuthStatus,
  fetchIncidents,
  fetchMetrics,
  fetchSoarQueueApi,
  getApiBaseUrl,
  getAuthSession,
  ingestLiveEventAndRefresh,
  loginUser,
  rejectSoarActionApi,
  setRuntimeApiBaseUrl,
  trainMlModelApi,
  updateAlertStatusApi,
  updateIncidentApi,
} from './services/trailguardApi';
import {
  AlertEvent,
  AuditEntry,
  AuthSession,
  AuthStatus,
  DashboardMetrics,
  DataOrigin,
  EndpointCapabilityStatus,
  Incident,
  IncidentStatus,
  NavSection,
  ResponseQueueItem,
  Severity,
  SystemStatus,
  ThreatAnalysis,
  TimeRangeFilter,
  ToastNotice,
} from './types/soc';
import {
  buildSystemEndpointStatuses,
  computeDashboardMetrics,
} from './utils/socAnalytics';
import { DashboardView } from './views/DashboardView';
import { AlertsView } from './views/AlertsView';
import { IncidentsView } from './views/IncidentsView';
import { AiInvestigationView } from './views/AiInvestigationView';
import {
  AuditTrailView,
  LogManagementView,
  PerformanceView,
  ResponseQueueView,
  SettingsView,
  SimulationLabView,
} from './views/OperationsViews';

const INITIAL_SYSTEM_STATUS: SystemStatus = {
  service_name: 'TrailGuard FastAPI Backend',
  connection_status: 'disconnected',
  last_updated: 'Pending initial check',
  lastSuccessfulSync: null,
  connectionState: 'disconnected',
  apiBaseUrl: getApiBaseUrl() || 'Not configured (Demo fallback active)',
  latencyMs: null,
  dataOrigin: 'sample',
  message: 'Checking FastAPI backend health...',
  error: null,
  lastChecked: 'Initial',
  tools: [
    { name: 'FastAPI Core API', status: 'disconnected', detail: 'Pending health probe' },
    { name: 'SQLite Telemetry Store', status: 'unavailable', detail: 'Demo dataset active' },
    { name: 'Event Ingestion Pipeline', status: 'disconnected', detail: 'Pending health probe' },
    { name: 'Incident Read API', status: 'disconnected', detail: 'Pending health probe' },
    { name: 'ML & AI Investigation Service', status: 'unavailable', detail: 'Not available' },
    { name: 'SOAR & Incident Write API', status: 'unavailable', detail: 'Read-only UI' },
  ],
};

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try {
      const saved = localStorage.getItem('trailguard-theme');
      return saved === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      localStorage.setItem('trailguard-theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const [activeSection, setActiveSection] = useState<NavSection>('dashboard');
  const [activeTenantId, setActiveTenantId] = useState<string>('techgium');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [systemStatus, setSystemStatus] = useState<SystemStatus>(INITIAL_SYSTEM_STATUS);
  const [dataOrigin, setDataOrigin] = useState<DataOrigin>('sample');
  const [alertsOrigin, setAlertsOrigin] = useState<DataOrigin>('sample');
  const [incidentsOrigin, setIncidentsOrigin] = useState<DataOrigin>('sample');
  const [alertsTotalCount, setAlertsTotalCount] = useState<number | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [apiError, setApiError] = useState<string | null>(null);
  const [alertsError, setAlertsError] = useState<string | null>(null);
  const [incidentsError, setIncidentsError] = useState<string | null>(null);
  const [lastSuccessfulSync, setLastSuccessfulSync] = useState<string | null>(null);
  const lastSuccessfulSyncRef = useRef<string | null>(null);
  const [endpointStatuses, setEndpointStatuses] = useState<EndpointCapabilityStatus[]>(() =>
    buildSystemEndpointStatuses({
      health: INITIAL_SYSTEM_STATUS,
      alertsOk: null,
      incidentsOk: null,
      metricsOk: null,
      lastSuccessfulSync: null,
    })
  );
  const [apiBaseUrl, setApiBaseUrl] = useState<string>(() => getApiBaseUrl());

  const [bannerDismissed, setBannerDismissed] = useState<boolean>(false);
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [dashboardTimeRange, setDashboardTimeRange] = useState<TimeRangeFilter>('7d');

  const [alerts, setAlerts] = useState<AlertEvent[]>(INITIAL_ALERTS);
  const [incidents, setIncidents] = useState<Incident[]>(INITIAL_INCIDENTS);
  const [backendMetrics, setBackendMetrics] = useState<DashboardMetrics | null>(null);
  const [responseQueue, setResponseQueue] =
    useState<ResponseQueueItem[]>(INITIAL_RESPONSE_QUEUE);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>(INITIAL_AUDIT_LOG);

  const [alertSeverityFilter, setAlertSeverityFilter] = useState<Severity | 'all'>('all');
  const [alertSearchQuery, setAlertSearchQuery] = useState<string>('');
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('INC-2025-0891');
  const [selectedInvestigationId, setSelectedInvestigationId] = useState<string>('EVT-92810-TG');

  const [authSession, setAuthSession] = useState<AuthSession | null>(() => getAuthSession());
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [authSupported, setAuthSupported] = useState<boolean>(false);
  const [soarSupported, setSoarSupported] = useState<boolean>(false);
  const [authModalOpen, setAuthModalOpen] = useState<boolean>(false);
  const [mlTraining, setMlTraining] = useState<boolean>(false);

  const [toasts, setToasts] = useState<ToastNotice[]>([]);

  const mlSupported = Boolean(systemStatus.ml);
  const canMutateBackend =
    systemStatus.connectionState === 'connected' &&
    authSupported &&
    (authSession?.user.role === 'admin' || authSession?.user.role === 'analyst');

  const pushToast = useCallback(
    (message: string, tone: ToastNotice['tone'] = 'primary') => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-2), { id, message, tone }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 3600);
    },
    []
  );

  const addAudit = useCallback(
    (action: string, target: string, outcome: AuditEntry['outcome'] = 'SUCCESS') => {
      const id = `AUD-${Math.floor(9015 + Math.random() * 800)}`;
      const now = new Date().toISOString().slice(11, 19) + ' UTC';
      const hash = Math.random().toString(16).slice(2, 10) + '...4e1a';
      setAuditLog((prev) => [
        { id, timestamp: now, actor: 'SOC Analyst (Tier 1)', action, target, outcome, hash },
        ...prev,
      ]);
    },
    []
  );

  const synchronizeFromBackend = useCallback(
    async (showNotification = false, rangeOverride: TimeRangeFilter = '7d') => {
      setIsLoading(true);
      try {
        const [health, alertsRes, incidentsRes, authStatusRes, soarRes] = await Promise.all([
          checkHealth(),
          fetchAlerts(),
          fetchIncidents(),
          fetchAuthStatus(),
          fetchSoarQueueApi(),
        ]);

        const currentSession = getAuthSession();
        const auditRes =
          health.connectionState === 'connected' && currentSession
            ? await fetchAuditLogsApi()
            : null;

        const nextAuthSupported =
          health.connectionState === 'connected' && authStatusRes.dataOrigin === 'backend';
        const nextSoarSupported =
          health.connectionState === 'connected' && soarRes.dataOrigin === 'backend';

        setAuthStatus(nextAuthSupported ? authStatusRes.data : null);
        setAuthSupported(nextAuthSupported);
        setSoarSupported(nextSoarSupported);

        const effectiveAlerts = alertsRes.dataOrigin === 'backend' ? alertsRes.data : [];
        const effectiveIncidents = incidentsRes.dataOrigin === 'backend' ? incidentsRes.data : [];
        const metricsRes = await fetchMetrics(effectiveAlerts, effectiveIncidents, rangeOverride);

        const fullSyncSucceeded =
          health.connectionState === 'connected' &&
          alertsRes.dataOrigin === 'backend' &&
          incidentsRes.dataOrigin === 'backend' &&
          metricsRes.dataOrigin === 'backend';

        const nextSyncStamp = fullSyncSucceeded
          ? health.lastSuccessfulSync ?? new Date().toISOString()
          : lastSuccessfulSyncRef.current;

        if (fullSyncSucceeded && nextSyncStamp) {
          lastSuccessfulSyncRef.current = nextSyncStamp;
          setLastSuccessfulSync(nextSyncStamp);
        }

        const nextEndpoints = buildSystemEndpointStatuses({
          health,
          alertsOk: health.connectionState === 'connected' ? alertsRes.dataOrigin === 'backend' : null,
          alertsError: alertsRes.error,
          incidentsOk:
            health.connectionState === 'connected' ? incidentsRes.dataOrigin === 'backend' : null,
          incidentsError: incidentsRes.error,
          metricsOk:
            health.connectionState === 'connected' ? metricsRes.dataOrigin === 'backend' : null,
          metricsError: metricsRes.error,
          soarOk: nextSoarSupported,
          authAuthenticated: nextAuthSupported && Boolean(currentSession),
          lastSuccessfulSync: nextSyncStamp,
        });

        setEndpointStatuses(nextEndpoints);
        setSystemStatus({
          ...health,
          lastSuccessfulSync: nextSyncStamp,
          endpoints: nextEndpoints,
        });
        setBackendMetrics(metricsRes.dataOrigin === 'backend' ? metricsRes.data : null);

        if (health.connectionState === 'connected') {
          if (soarRes.dataOrigin === 'backend') {
            setResponseQueue(soarRes.data);
          } else {
            setResponseQueue([]);
          }
          if (auditRes && auditRes.dataOrigin === 'backend') {
            setAuditLog(auditRes.data);
          } else {
            const demoAuditIds = new Set(INITIAL_AUDIT_LOG.map((entry) => entry.id));
            setAuditLog((prev) => prev.filter((entry) => !demoAuditIds.has(entry.id)));
          }

          if (alertsRes.dataOrigin === 'backend') {
            setAlerts(alertsRes.data);
            setAlertsOrigin('backend');
            setAlertsTotalCount(alertsRes.totalCount ?? alertsRes.data.length);
            setAlertsError(null);
            setSelectedInvestigationId((prev) =>
              alertsRes.data.some((a) => a.event_id === prev)
                ? prev
                : (alertsRes.data[0]?.event_id ?? '')
            );
          } else {
            // Backend /health is connected, but /api/alerts failed: do not mix sample alerts into live mode
            setAlerts([]);
            setAlertsOrigin('backend');
            setAlertsTotalCount(0);
            setAlertsError(alertsRes.error ?? 'Unable to load alerts from /api/alerts.');
            setSelectedInvestigationId('');
          }

          if (incidentsRes.dataOrigin === 'backend') {
            setIncidents(incidentsRes.data);
            setIncidentsOrigin('backend');
            setIncidentsError(null);
            setSelectedIncidentId((prev) =>
              incidentsRes.data.some((inc) => inc.id === prev || inc.incident_id === prev)
                ? prev
                : (incidentsRes.data[0]?.id ?? '')
            );
          } else {
            // Backend /health is connected, but /api/incidents failed: do not mix sample dossiers into live mode
            setIncidents([]);
            setIncidentsOrigin('backend');
            setIncidentsError(incidentsRes.error ?? 'Unable to load incidents from /api/incidents.');
            setSelectedIncidentId('');
          }
        } else {
          setAlerts(INITIAL_ALERTS);
          setAlertsOrigin('sample');
          setAlertsTotalCount(null);
          setAlertsError(
            getApiBaseUrl() ? (alertsRes.error ?? health.message) : null
          );
          setIncidents(INITIAL_INCIDENTS);
          setIncidentsOrigin('sample');
          setIncidentsError(
            getApiBaseUrl() ? (incidentsRes.error ?? health.message) : null
          );
          setResponseQueue(INITIAL_RESPONSE_QUEUE);
          setAuditLog(INITIAL_AUDIT_LOG);
          setSelectedIncidentId((prev) =>
            INITIAL_INCIDENTS.some((inc) => inc.id === prev)
              ? prev
              : (INITIAL_INCIDENTS[0]?.id ?? '')
          );
        }

        const resolvedOrigin: DataOrigin =
          health.connectionState === 'connected' &&
          (alertsRes.dataOrigin === 'backend' ||
            incidentsRes.dataOrigin === 'backend' ||
            metricsRes.dataOrigin === 'backend')
            ? 'backend'
            : 'sample';
        setDataOrigin(resolvedOrigin);

        const errorMessages = [alertsRes.error, incidentsRes.error, metricsRes.error].filter(
          (msg): msg is string => Boolean(msg)
        );
        setApiError(errorMessages.length > 0 ? errorMessages[0] : null);

        if (showNotification) {
          if (health.connectionState === 'connected' && errorMessages.length === 0) {
            pushToast(`Connected to FastAPI backend (${health.latencyMs}ms).`, 'primary');
            addAudit('Verified FastAPI /health telemetry bridge', health.apiBaseUrl, 'SUCCESS');
          } else if (health.connectionState === 'connected') {
            pushToast(`Backend connected with partial errors: ${errorMessages[0]}`, 'warning');
          } else {
            pushToast(
              `Backend ${health.connectionState}; using labelled sample data.`,
              health.connectionState === 'unavailable' ? 'warning' : 'info'
            );
          }
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unexpected backend sync failure.';
        setApiError(message);
        setAlertsError(getApiBaseUrl() ? message : null);
        setAlertsOrigin('sample');
        setAlertsTotalCount(null);
        setIncidentsOrigin('sample');
        setIncidentsError(getApiBaseUrl() ? message : null);
        setDataOrigin('sample');
        if (showNotification) {
          pushToast(`Sync error (${message}); using labelled sample data.`, 'warning');
        }
      } finally {
        setIsLoading(false);
      }
    },
    [addAudit, pushToast]
  );

  useEffect(() => {
    void synchronizeFromBackend(false, '7d');
  }, [synchronizeFromBackend]);

  const dashboardMetrics = useMemo(() => {
    if (
      backendMetrics &&
      dataOrigin === 'backend' &&
      backendMetrics.timeRange === dashboardTimeRange
    ) {
      return backendMetrics;
    }
    return computeDashboardMetrics(alerts, incidents, dashboardTimeRange, dataOrigin);
  }, [backendMetrics, alerts, incidents, dashboardTimeRange, dataOrigin]);

  const simSeqRef = useRef<number>(92810);

  const handleSimulateIngest = async (customScenario?: {
    title: string;
    tag: string;
    host: string;
    hostKey: string;
    sourceTool: string;
    sourceKey: string;
    severity: 'critical' | 'high' | 'medium';
    description: string;
    mitreId: string;
  }) => {
    const nextSeq = Math.max(simSeqRef.current + 1, 92811 + alerts.length);
    simSeqRef.current = nextSeq;
    const newId = `EVT-${nextSeq}-TG`;
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const nowDisplay = nowIso.slice(0, 19).replace('T', ' ') + ' UTC';
    const scenario = customScenario ?? {
      title: 'Suspicious Container Escape Probe',
      tag: 'CVE-2024-21626',
      host: 'k8s-ingress-prod-02',
      hostKey: 'k8s-ingress',
      sourceTool: 'Sysmon',
      sourceKey: 'sysmon',
      severity: 'high' as const,
      description: 'Simulated container process procfs fd traversal targeting host namespace',
      mitreId: 'T1611',
    };

    const apiSourceTool =
      scenario.sourceTool === 'Wazuh' ||
      scenario.sourceTool === 'Sysmon' ||
      scenario.sourceTool === 'Suricata'
        ? scenario.sourceTool
        : scenario.sourceKey === 'suricata' || scenario.sourceKey === 'zeek'
          ? 'Suricata'
          : scenario.sourceKey === 'edr' || scenario.sourceKey === 'sysmon'
            ? 'Sysmon'
            : 'Wazuh';

    if (systemStatus.connectionState !== 'connected') {
      const demoAlert: AlertEvent = {
        id: newId,
        event_id: newId,
        severity: scenario.severity,
        timestamp: nowDisplay,
        relativeTime: 'Just now',
        streamSeq: `#${49103 + alerts.length}`,
        title: scenario.title,
        event_type: scenario.title,
        tag: scenario.tag,
        description: scenario.description,
        host: scenario.host,
        hostKey: scenario.hostKey,
        source_tool: apiSourceTool,
        sourceTool: apiSourceTool,
        sourceKey: scenario.sourceKey,
        sourceDetail: `${apiSourceTool} · sim_ingest`,
        raw_reference: `sample:sim_${nextSeq}`,
        anomalyScore: 0,
        hasAnomalyScore: false,
        anomalyLabel: 'Simulated (Unscored)',
        tabCategory: 'simulation',
        status: 'active',
        isSimulated: true,
        dataOrigin: 'sample',
        attributes: {
          ref: `sample:sim_${nextSeq}`,
          originIp: '198.51.100.88 (Sim Lab)',
          userTarget: 'svc-ingress-worker',
          targetProcess: '/usr/bin/runc',
          spawnedChild: '/bin/sh -c cat /proc/self/cwd',
          sessionTty: 'pts/4',
          geoLocation: 'Simulated VPC-LAB-09',
          sha256: '4a91...cc82',
        },
        mitre: [
          {
            id: scenario.mitreId,
            tactic: 'Simulated Tactic',
            technique: scenario.title,
            detail: scenario.tag,
          },
        ],
        rawPayload: {
          event_version: '1.4.0',
          engine: 'trailguard_simulator',
          rule: scenario.tag,
          simulation: true,
        },
      };

      setAlerts((prev) => [demoAlert, ...prev.filter((a) => a.event_id !== newId)]);
      addAudit(`Ingested simulated telemetry event ${newId} (Demo mode)`, scenario.host, 'FLAGGED');
      pushToast(`Added simulated event ${newId} (Demo mode).`, 'info');
      return;
    }

    setIsLoading(true);
    try {
      const outcome = await ingestLiveEventAndRefresh(
        {
          event_id: newId,
          timestamp: nowIso,
          host: scenario.host,
          source_tool: apiSourceTool,
          event_type: scenario.title,
          severity: scenario.severity,
          description: `SYNTHETIC SAMPLE ONLY — ${scenario.description}`,
          raw_reference: `sample:sim_${nextSeq}`,
        },
        {
          currentIncidents: incidents,
          timeRange: dashboardTimeRange,
        }
      );

      if (!outcome.ingested) {
        const errMsg = outcome.error ?? 'Backend event ingestion failed.';
        setApiError(errMsg);
        addAudit(`Failed live event ingestion ${newId}`, scenario.host, 'FLAGGED');
        pushToast(
          `Backend ingest failed (${errMsg}); live dashboard data unchanged.`,
          'warning'
        );
        return;
      }

      if (outcome.alertsResult?.dataOrigin === 'backend') {
        setAlerts(outcome.alertsResult.data);
        setAlertsOrigin('backend');
        setAlertsTotalCount(
          outcome.alertsResult.totalCount ?? outcome.alertsResult.data.length
        );
        setAlertsError(null);
      } else if (outcome.alertsResult?.error) {
        setAlertsError(outcome.alertsResult.error);
      }
      if (outcome.metricsResult?.dataOrigin === 'backend') {
        setBackendMetrics(outcome.metricsResult.data);
      }

      if (outcome.refreshError) {
        setApiError(outcome.refreshError);
        addAudit(`Ingested event ${newId} (HTTP 201); partial refresh error`, scenario.host, 'FLAGGED');
        pushToast(
          `Event ${newId} ingested (HTTP 201), but refresh failed: ${outcome.refreshError}`,
          'warning'
        );
      } else {
        setApiError(null);
        setAlertsError(null);
        setDataOrigin('backend');
        addAudit(
          outcome.alertGeneratedByBackend
            ? `Ingested event ${newId} (HTTP 201) & refreshed backend alert`
            : `Ingested event ${newId} (HTTP 201); refreshed backend metrics`,
          scenario.host,
          'SUCCESS'
        );
        if (outcome.alertGeneratedByBackend) {
          pushToast(
            `Ingested ${newId} (HTTP 201) and refreshed backend alerts & metrics.`,
            'primary'
          );
        } else {
          const totalEventsCount = outcome.metricsResult?.data.total_events ?? 'updated';
          pushToast(
            `Event ${newId} stored (HTTP 201 · total events: ${totalEventsCount}); backend did not generate an alert.`,
            'info'
          );
        }
      }
    } finally {
      setIsLoading(false);
    }
  };

  const refreshLiveAuditAndSoar = useCallback(async () => {
    const [soarRes, auditRes] = await Promise.all([
      fetchSoarQueueApi(),
      getAuthSession() ? fetchAuditLogsApi() : Promise.resolve(null),
    ]);
    if (soarRes.dataOrigin === 'backend') {
      setResponseQueue(soarRes.data);
    }
    if (auditRes && auditRes.dataOrigin === 'backend') {
      setAuditLog(auditRes.data);
    }
  }, []);

  const handleAlertQuickAction = async (
    alertId: string,
    action: 'isolate' | 'revoke' | 'false_positive'
  ) => {
    const target = alerts.find((a) => a.event_id === alertId);
    if (!target) return;

    if (systemStatus.connectionState === 'connected') {
      if (!canMutateBackend) {
        pushToast('Sign in with an Analyst or Admin account to triage live alerts.', 'warning');
        setAuthModalOpen(true);
        return;
      }
      const apiAlertKey = target.alert_id ?? target.event_id;
      if (action === 'isolate') {
        const [patchRes, soarRes] = await Promise.all([
          updateAlertStatusApi(apiAlertKey, 'proposal_staged'),
          createSoarProposalApi({
            action: `Proposal: Isolate Host ${target.host}`,
            target: target.host,
            source_ref: alertId,
            risk: 'HIGH',
            alert_id: target.alert_id ?? undefined,
          }),
        ]);
        if (soarRes.error || patchRes.error) {
          pushToast(soarRes.error ?? patchRes.error ?? 'Failed to stage isolation.', 'warning');
          return;
        }
        await Promise.all([
          fetchAlerts().then((r) => {
            if (r.dataOrigin === 'backend') setAlerts(r.data);
          }),
          refreshLiveAuditAndSoar(),
        ]);
        pushToast(`Dry-run isolation proposal staged in /api/soar/queue for ${target.host}.`, 'warning');
      } else if (action === 'revoke') {
        const soarRes = await createSoarProposalApi({
          action: `Proposal: Revoke Session on ${target.host}`,
          target: target.host,
          source_ref: alertId,
          risk: 'MEDIUM',
          alert_id: target.alert_id ?? undefined,
        });
        if (soarRes.error) {
          pushToast(soarRes.error, 'warning');
          return;
        }
        await refreshLiveAuditAndSoar();
        pushToast(`Dry-run session review staged for ${target.host}.`, 'info');
      } else {
        const patchRes = await updateAlertStatusApi(apiAlertKey, 'false_positive');
        if (patchRes.error) {
          pushToast(patchRes.error, 'warning');
          return;
        }
        await Promise.all([
          fetchAlerts().then((r) => {
            if (r.dataOrigin === 'backend') setAlerts(r.data);
          }),
          refreshLiveAuditAndSoar(),
        ]);
        pushToast(`${alertId} marked false positive and persisted in SQLite.`, 'info');
      }
      return;
    }

    if (action === 'isolate') {
      setAlerts((prev) =>
        prev.map((a) => (a.event_id === alertId ? { ...a, status: 'proposal_staged' } : a))
      );
      setResponseQueue((prev) => [
        {
          id: `SOAR-${Math.floor(4411 + Math.random() * 500)}`,
          action: `Proposal: Isolate Host ${target.host}`,
          target: target.host,
          sourceRef: alertId,
          requestedBy: 'SOC Analyst Tier 1',
          timestamp: new Date().toISOString().slice(11, 19) + ' UTC',
          risk: 'HIGH',
          status: 'PENDING BACKEND SOAR',
        },
        ...prev,
      ]);
      addAudit(`Staged containment proposal for ${target.host}`, alertId, 'QUEUED');
      pushToast(`Isolation proposal staged in Response Queue for ${target.host}.`, 'warning');
    } else if (action === 'revoke') {
      setResponseQueue((prev) => [
        {
          id: `SOAR-${Math.floor(4411 + Math.random() * 500)}`,
          action: `Proposal: Revoke TTY Session ${target.attributes.sessionTty}`,
          target: target.host,
          sourceRef: alertId,
          requestedBy: 'SOC Analyst Tier 1',
          timestamp: new Date().toISOString().slice(11, 19) + ' UTC',
          risk: 'MEDIUM',
          status: 'PENDING BACKEND SOAR',
        },
        ...prev,
      ]);
      addAudit(`Staged session revocation review (${target.attributes.sessionTty})`, target.host, 'QUEUED');
      pushToast(`Session review staged for ${target.attributes.sessionTty} on ${target.host}.`, 'info');
    } else {
      setAlerts((prev) =>
        prev.map((a) =>
          a.event_id === alertId ? { ...a, status: 'false_positive', tabCategory: 'suppressed' } : a
        )
      );
      addAudit(`Suppressed ${alertId} as false positive`, target.host, 'SUCCESS');
      pushToast(`${alertId} marked as false positive and moved to Suppressed.`, 'info');
    }
  };

  const handleCreateManualIncident = async (payload: {
    shortTitle: string;
    primaryHost: string;
    severity: Severity;
    tactic: string;
    description?: string;
  }) => {
    if (systemStatus.connectionState === 'connected') {
      if (!canMutateBackend) {
        pushToast('Sign in with an Analyst or Admin account to create live incidents.', 'warning');
        setAuthModalOpen(true);
        return;
      }
      const res = await createIncidentApi({
        title: payload.shortTitle,
        description:
          payload.description ||
          `Analyst triage dossier targeting ${payload.primaryHost} under ${payload.tactic}.`,
        severity: payload.severity,
        host: payload.primaryHost,
        assignee: authSession?.user.display_name,
        tactics: [payload.tactic],
      });
      if (res.error || !res.data) {
        pushToast(res.error ?? 'Failed to create incident.', 'warning');
        return;
      }
      await Promise.all([
        fetchIncidents().then((r) => {
          if (r.dataOrigin === 'backend') {
            setIncidents(r.data);
          }
        }),
        refreshLiveAuditAndSoar(),
      ]);
      setSelectedIncidentId(res.data.id);
      pushToast(`Created live incident ${res.data.incident_id} in SQLite.`, 'primary');
      return;
    }

    const idNum = 892 + incidents.length;
    const newId = `INC-2025-0${idNum}`;
    const nowTimestamp = new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
    const priorityMap: Record<Severity, Incident['priority']> = {
      critical: 'CRITICAL P1',
      high: 'HIGH P2',
      medium: 'MEDIUM P3',
      low: 'LOW P4',
    };
    const newIncident: Incident = {
      id: newId,
      incident_id: newId,
      title: `${newId}: ${payload.shortTitle}`,
      shortTitle: payload.shortTitle,
      priority: priorityMap[payload.severity],
      severity: payload.severity,
      status: 'open',
      statusLabel: 'OPEN',
      timestamp: nowTimestamp,
      description:
        payload.description ||
        `Manual analyst triage case targeting ${payload.primaryHost} under ${payload.tactic}.`,
      timeLabel: 'Just now',
      primaryHost: payload.primaryHost,
      hasPrimaryHost: true,
      signalSummary: '1 manual signal / 1 host',
      assignee: 'SOC Analyst Tier 1',
      hasAssignee: true,
      assigneeInitials: 'SA',
      assigneeType: 'sa',
      footerRight: 'Opened manually (Demo)',
      openedAt: 'Opened just now (UTC)',
      blastRadiusLabel: `BLAST RADIUS: ${payload.severity.toUpperCase()}`,
      tactics: [payload.tactic],
      vectors: ['#CredentialAccess'],
      isSampleData: true,
      dataOrigin: 'sample',
      hasTimeline: true,
      notesSupported: true,
      notes: [],
      hasRecommendation: true,
      scope: {
        primaryTarget: payload.primaryHost,
        primaryTargetSub: 'Manual Analyst Triage',
        sourceOrigin: 'Analyst Escalation',
        sourceOriginSub: 'SOC Tier 1 Desk',
        detectedTactic: payload.tactic,
        detectedTacticSub: 'Manual case filing',
        aiConfidence: 'Unscored (Manual)',
        aiEngine: 'Analyst Filing',
      },
      timeline: [
        {
          time: new Date().toISOString().slice(11, 19) + ' UTC',
          title: 'Manual Incident Opened by SOC Analyst',
          badge: 'Tier 1 SOC',
          severity: 'primary',
          description: `Case opened manually targeting ${payload.primaryHost} under ${payload.tactic}.`,
        },
      ],
      signals: [
        {
          eventId: `EV-${98300 + incidents.length}`,
          timestamp: new Date().toISOString().slice(11, 23),
          host: payload.primaryHost,
          sourceTool: 'Manual Entry',
          sourceColor: 'primary',
          classification: payload.shortTitle,
          severity: payload.severity === 'critical' ? 'CRIT' : 'HIGH',
          rawReference: `ref:manual_${idNum}`,
        },
      ],
      playbookName: 'Stage Triage Playbook Proposal',
      isolateTarget: `Stage ${payload.primaryHost} Isolation`,
      recommendation:
        'Collect volatile memory snapshot and verify active network sockets before proposing host isolation.',
      linkedAlertId: alerts[0]?.event_id ?? 'EVT-92810-TG',
    };

    setIncidents((prev) => [newIncident, ...prev]);
    setSelectedIncidentId(newId);
    addAudit(`Created manual incident ${newId} (Demo mode)`, payload.primaryHost, 'QUEUED');
    pushToast(`Created demo incident dossier ${newId}.`, 'primary');
  };

  const handleUpdateIncidentStatus = async (id: string, nextStatus: IncidentStatus) => {
    if (systemStatus.connectionState === 'connected') {
      if (!canMutateBackend) {
        pushToast('Sign in with an Analyst or Admin account to update incident status.', 'warning');
        setAuthModalOpen(true);
        return;
      }
      const res = await updateIncidentApi(id, { status: nextStatus });
      if (res.error) {
        pushToast(res.error, 'warning');
        return;
      }
      await Promise.all([
        fetchIncidents().then((r) => {
          if (r.dataOrigin === 'backend') setIncidents(r.data);
        }),
        refreshLiveAuditAndSoar(),
      ]);
      pushToast(`Incident ${id} status updated to ${nextStatus.toUpperCase()}.`, 'primary');
      return;
    }

    setIncidents((prev) =>
      prev.map((inc) =>
        inc.id === id
          ? {
              ...inc,
              status: nextStatus,
              statusLabel: nextStatus === 'resolved' ? 'RESOLVED' : 'OPEN',
            }
          : inc
      )
    );
    addAudit(
      nextStatus === 'resolved' ? `Resolved incident ${id}` : `Reopened incident ${id}`,
      id,
      'SUCCESS'
    );
    pushToast(
      nextStatus === 'resolved'
        ? `Incident ${id} marked resolved (Demo mode).`
        : `Incident ${id} reopened for triage (Demo mode).`,
      'primary'
    );
  };

  const handleAddIncidentNote = async (incidentId: string, content: string) => {
    if (systemStatus.connectionState === 'connected') {
      if (!canMutateBackend) {
        pushToast('Sign in with an Analyst or Admin account to post notes.', 'warning');
        setAuthModalOpen(true);
        return;
      }
      const res = await addIncidentNoteApi(incidentId, content);
      if (res.error) {
        pushToast(res.error, 'warning');
        return;
      }
      await Promise.all([
        fetchIncidents().then((r) => {
          if (r.dataOrigin === 'backend') setIncidents(r.data);
        }),
        refreshLiveAuditAndSoar(),
      ]);
      pushToast(`Added analyst note to ${incidentId}.`, 'primary');
      return;
    }

    const nowDisplay = new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
    setIncidents((prev) =>
      prev.map((inc) =>
        inc.id === incidentId
          ? {
              ...inc,
              notes: [
                ...(inc.notes ?? []),
                {
                  id: `note-${Date.now()}`,
                  content,
                  author: 'SOC Analyst (Demo)',
                  timestamp: nowDisplay,
                  rawTimestamp: new Date().toISOString(),
                },
              ],
            }
          : inc
      )
    );
    addAudit(`Recorded investigation note on ${incidentId} (Demo)`, incidentId, 'SUCCESS');
    pushToast(`Added demo investigation note to ${incidentId}.`, 'primary');
  };

  const handleAnalyzeEvent = useCallback(
    async (eventId: string): Promise<ThreatAnalysis> => {
      const targetAlert = alerts.find((a) => a.event_id === eventId);
      const res = await analyzeEvent(eventId, targetAlert, {
        backendConnected: systemStatus.connectionState === 'connected',
      });
      return res.data;
    },
    [alerts, systemStatus.connectionState]
  );

  const handleAiAnalystAction = async (
    eventId: string,
    action: 'approve' | 'pcap' | 'escalate' | 'false_positive'
  ) => {
    if (systemStatus.connectionState === 'connected') {
      if (!canMutateBackend) {
        pushToast('Sign in with an Analyst or Admin account to execute triage actions.', 'warning');
        setAuthModalOpen(true);
        return;
      }
      const targetAlert = alerts.find((a) => a.event_id === eventId);
      const alertKey = targetAlert?.alert_id ?? eventId;
      if (action === 'approve') {
        const res = await updateAlertStatusApi(alertKey, 'triaged');
        if (res.error) {
          pushToast(res.error, 'warning');
          return;
        }
        await Promise.all([
          fetchAlerts().then((r) => {
            if (r.dataOrigin === 'backend') setAlerts(r.data);
          }),
          refreshLiveAuditAndSoar(),
        ]);
      } else if (action === 'false_positive') {
        const res = await updateAlertStatusApi(alertKey, 'false_positive');
        if (res.error) {
          pushToast(res.error, 'warning');
          return;
        }
        await Promise.all([
          fetchAlerts().then((r) => {
            if (r.dataOrigin === 'backend') setAlerts(r.data);
          }),
          refreshLiveAuditAndSoar(),
        ]);
      } else if (action === 'pcap') {
        const res = await createSoarProposalApi({
          action: `Dry-Run Packet Capture: ${targetAlert?.host ?? eventId}`,
          target: targetAlert?.host ?? eventId,
          source_ref: eventId,
          risk: 'MEDIUM',
          alert_id: targetAlert?.alert_id ?? undefined,
        });
        if (res.error) {
          pushToast(res.error, 'warning');
          return;
        }
        await refreshLiveAuditAndSoar();
      } else if (action === 'escalate') {
        const res = await createIncidentApi({
          title: `Escalated ${targetAlert?.event_type ?? eventId}`,
          description: targetAlert?.description ?? `Tier 2 escalation from ${eventId}`,
          severity: targetAlert?.severity ?? 'high',
          host: targetAlert?.host,
          linked_event_id: eventId,
          linked_alert_id: targetAlert?.alert_id ?? undefined,
        });
        if (res.error) {
          pushToast(res.error, 'warning');
          return;
        }
        await Promise.all([
          fetchIncidents().then((r) => {
            if (r.dataOrigin === 'backend') setIncidents(r.data);
          }),
          refreshLiveAuditAndSoar(),
        ]);
      }
      return;
    }

    const labelMap = {
      approve: `Approved AI hypothesis & locked case ${eventId}`,
      pcap: `Staged PCAP capture request for ${eventId}`,
      escalate: `Escalated ${eventId} to Tier 2 Lead`,
      false_positive: `Flagged ${eventId} as false positive`,
    };
    addAudit(labelMap[action], eventId, action === 'false_positive' ? 'FLAGGED' : 'SUCCESS');
  };

  const handleTrainMlModel = async () => {
    if (systemStatus.connectionState !== 'connected' || authSession?.user.role !== 'admin') {
      pushToast('Admin session required to retrain the IsolationForest model.', 'warning');
      setAuthModalOpen(true);
      return;
    }
    setMlTraining(true);
    try {
      const res = await trainMlModelApi();
      if (res.error || !res.data?.trained) {
        pushToast(res.error ?? 'Failed to train IsolationForest model.', 'warning');
        return;
      }
      pushToast(
        `Trained ${res.data.model_version ?? 'iforest-soc-v1'} on ${res.data.training_samples ?? 0} samples.`,
        'primary'
      );
      await synchronizeFromBackend(false, dashboardTimeRange);
    } finally {
      setMlTraining(false);
    }
  };

  return (
    <div className="min-h-screen bg-surface-container-lowest text-text-primary">
      <Sidebar
        activeSection={activeSection}
        onNavigate={setActiveSection}
        activeTenantId={activeTenantId}
        onSelectTenant={(id) => {
          setActiveTenantId(id);
          pushToast('Switched SOC tenant workspace.', 'info');
        }}
        systemStatus={systemStatus}
        authSession={authSession}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="lg:pl-64">
        <TopHeader
          activeSection={activeSection}
          systemStatus={systemStatus}
          dataOrigin={dataOrigin}
          authSession={authSession}
          authSupported={authSupported}
          theme={theme}
          onToggleTheme={() => {
            const next = theme === 'dark' ? 'light' : 'dark';
            toggleTheme();
            pushToast(
              next === 'light'
                ? 'Switched to high-contrast light mode.'
                : 'Switched to dark SOC mode.',
              'info'
            );
          }}
          alerts={alerts}
          incidents={incidents}
          onOpenMenu={() => setMobileMenuOpen(true)}
          onNavigate={setActiveSection}
          onOpenAuth={() => setAuthModalOpen(true)}
          onInspectAlert={(alertId) => {
            setSelectedInvestigationId(alertId);
            setActiveSection('ai-investigation');
          }}
          onSelectIncident={(incId) => {
            setSelectedIncidentId(incId);
            setActiveSection('incidents');
          }}
          onSelectHost={(hostname) => {
            setAlertSeverityFilter('all');
            setAlertSearchQuery(hostname);
            setActiveSection('threat-detection');
            pushToast(`Filtered threat stream by host: ${hostname}`, 'info');
          }}
        />

        <main className="relative pt-16 bg-surface-container-lowest min-h-screen">
          {activeSection === 'dashboard' && (
            <DashboardView
              alerts={alerts}
              incidents={incidents}
              metrics={dashboardMetrics}
              systemStatus={systemStatus}
              isLoading={isLoading}
              apiError={apiError}
              alertsError={alertsError}
              alertsOrigin={alertsOrigin}
              incidentsOrigin={incidentsOrigin}
              timeRange={dashboardTimeRange}
              onChangeTimeRange={(range) => {
                setDashboardTimeRange(range);
                if (dataOrigin === 'backend') {
                  void fetchMetrics(alerts, incidents, range).then((res) => {
                    if (res.dataOrigin === 'backend') {
                      setBackendMetrics(res.data);
                    }
                  });
                }
              }}
              bannerDismissed={bannerDismissed}
              onDismissBanner={() => setBannerDismissed(true)}
              onReconnectApi={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              onRefreshTelemetry={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              onRetryAlerts={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              onNavigate={setActiveSection}
              onFilterAlertsBySeverity={(sev) => {
                setAlertSearchQuery('');
                setAlertSeverityFilter(sev);
                setActiveSection('threat-detection');
              }}
              onSelectIncident={(incId) => {
                setSelectedIncidentId(incId);
                setActiveSection('incidents');
              }}
              onInspectAlert={(alertId) => {
                setSelectedInvestigationId(alertId);
                setActiveSection('ai-investigation');
              }}
            />
          )}

          {activeSection === 'threat-detection' && (
            <AlertsView
              alerts={alerts}
              systemStatus={systemStatus}
              dataOrigin={alertsOrigin}
              totalCount={alertsTotalCount}
              isLoading={isLoading}
              apiError={alertsError}
              initialSeverityFilter={alertSeverityFilter}
              initialSearchQuery={alertSearchQuery}
              autoRefresh={autoRefresh}
              onToggleAutoRefresh={() => setAutoRefresh((prev) => !prev)}
              onSimulateIngest={() => void handleSimulateIngest()}
              onInspectAlert={(alertId) => {
                setSelectedInvestigationId(alertId);
                setActiveSection('ai-investigation');
              }}
              onQuickAction={(alertId, action) => void handleAlertQuickAction(alertId, action)}
              onRetry={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              authSupported={authSupported}
              canMutateBackend={canMutateBackend}
              onOpenAuth={() => setAuthModalOpen(true)}
              onToast={pushToast}
            />
          )}

          {activeSection === 'incidents' && (
            <IncidentsView
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              systemStatus={systemStatus}
              dataOrigin={incidentsOrigin}
              isLoading={isLoading}
              apiError={incidentsError}
              onSelectIncident={setSelectedIncidentId}
              onCreateIncident={(payload) => void handleCreateManualIncident(payload)}
              onUpdateIncidentStatus={(id, status) => void handleUpdateIncidentStatus(id, status)}
              onAddNote={handleAddIncidentNote}
              authSupported={authSupported}
              canMutateBackend={canMutateBackend}
              onOpenAuth={() => setAuthModalOpen(true)}
              onDispatchPlaybook={async (inc) => {
                if (systemStatus.connectionState === 'connected') {
                  if (!canMutateBackend) {
                    pushToast('Sign in with an Analyst or Admin account to stage SOAR playbooks.', 'warning');
                    setAuthModalOpen(true);
                    return;
                  }
                  const res = await createSoarProposalApi({
                    action: inc.playbookName,
                    target: inc.primaryHost,
                    source_ref: inc.id,
                    risk: 'MEDIUM',
                    incident_id: inc.incident_id,
                  });
                  if (res.error) {
                    pushToast(res.error, 'warning');
                    return;
                  }
                  await refreshLiveAuditAndSoar();
                  pushToast(`Playbook proposal "${inc.playbookName}" staged in /api/soar/queue.`, 'info');
                  return;
                }
                setResponseQueue((prev) => [
                  {
                    id: `SOAR-${Math.floor(4420 + Math.random() * 500)}`,
                    action: inc.playbookName,
                    target: inc.primaryHost,
                    sourceRef: inc.id,
                    requestedBy: 'SOC Analyst Tier 1',
                    timestamp: new Date().toISOString().slice(11, 19) + ' UTC',
                    risk: 'MEDIUM',
                    status: 'PENDING BACKEND SOAR',
                  },
                  ...prev,
                ]);
                addAudit(`Staged playbook proposal ${inc.playbookName}`, inc.id, 'QUEUED');
                pushToast(`Playbook proposal "${inc.playbookName}" staged in Response Queue.`, 'info');
              }}
              onQueueIsolation={async (inc) => {
                if (systemStatus.connectionState === 'connected') {
                  if (!canMutateBackend) {
                    pushToast('Sign in with an Analyst or Admin account to stage isolation.', 'warning');
                    setAuthModalOpen(true);
                    return;
                  }
                  const res = await createSoarProposalApi({
                    action: inc.isolateTarget,
                    target: inc.primaryHost,
                    source_ref: inc.id,
                    risk: 'HIGH',
                    incident_id: inc.incident_id,
                  });
                  if (res.error) {
                    pushToast(res.error, 'warning');
                    return;
                  }
                  await refreshLiveAuditAndSoar();
                  pushToast(`Dry-run isolation proposal staged in /api/soar/queue for ${inc.primaryHost}.`, 'warning');
                  return;
                }
                setResponseQueue((prev) => [
                  {
                    id: `SOAR-${Math.floor(4420 + Math.random() * 500)}`,
                    action: inc.isolateTarget,
                    target: inc.primaryHost,
                    sourceRef: inc.id,
                    requestedBy: 'SOC Analyst Tier 1',
                    timestamp: new Date().toISOString().slice(11, 19) + ' UTC',
                    risk: 'HIGH',
                    status: 'PENDING BACKEND SOAR',
                  },
                  ...prev,
                ]);
                addAudit(`Staged isolation proposal for ${inc.primaryHost}`, inc.id, 'QUEUED');
                pushToast(`Isolation proposal staged for ${inc.primaryHost} (pending backend SOAR).`, 'warning');
              }}
              onInspectInAi={(alertId) => {
                setSelectedInvestigationId(alertId);
                setActiveSection('ai-investigation');
              }}
              onRefreshIncidents={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              onToast={pushToast}
            />
          )}

          {activeSection === 'ai-investigation' && (
            <AiInvestigationView
              selectedEventId={selectedInvestigationId}
              alerts={alerts}
              systemStatus={systemStatus}
              isLoading={isLoading}
              apiError={alertsError ?? apiError}
              onSelectEventId={setSelectedInvestigationId}
              onAnalyzeEvent={handleAnalyzeEvent}
              onAnalystAction={(id, action) => void handleAiAnalystAction(id, action)}
              onNavigateAlerts={() => setActiveSection('threat-detection')}
              onRetry={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              authSupported={authSupported}
              canMutateBackend={canMutateBackend}
              onOpenAuth={() => setAuthModalOpen(true)}
            />
          )}

          {activeSection === 'simulation-lab' && (
            <SimulationLabView
              isBackendConnected={systemStatus.connectionState === 'connected'}
              onInjectScenario={(scenario) => {
                void handleSimulateIngest(scenario);
              }}
            />
          )}

          {activeSection === 'response-queue' && (
            <ResponseQueueView
              queue={responseQueue}
              systemStatus={systemStatus}
              soarSupported={soarSupported}
              authSupported={authSupported}
              canMutateBackend={canMutateBackend}
              onOpenAuth={() => setAuthModalOpen(true)}
              onApprove={async (id) => {
                if (systemStatus.connectionState === 'connected') {
                  if (!canMutateBackend) {
                    pushToast('Sign in with an Analyst or Admin account to approve dry-runs.', 'warning');
                    setAuthModalOpen(true);
                    return;
                  }
                  const res = await approveSoarActionApi(id);
                  if (res.error) {
                    pushToast(res.error, 'warning');
                    return;
                  }
                  await refreshLiveAuditAndSoar();
                  pushToast(`Recorded dry-run approval for ${id} in FastAPI /api/soar.`, 'primary');
                  return;
                }
                setResponseQueue((prev) =>
                  prev.map((q) => (q.id === id ? { ...q, status: 'APPROVED DRY-RUN' } : q))
                );
                addAudit(`Recorded dry-run approval for ${id} (SOAR offline)`, id, 'QUEUED');
                pushToast(
                  `Recorded analyst approval for ${id} (dry-run; backend SOAR unavailable).`,
                  'info'
                );
              }}
              onReject={async (id) => {
                if (systemStatus.connectionState === 'connected') {
                  if (!canMutateBackend) {
                    pushToast('Sign in with an Analyst or Admin account to reject proposals.', 'warning');
                    setAuthModalOpen(true);
                    return;
                  }
                  const res = await rejectSoarActionApi(id);
                  if (res.error) {
                    pushToast(res.error, 'warning');
                    return;
                  }
                  await refreshLiveAuditAndSoar();
                  pushToast(`SOAR proposal ${id} dismissed in FastAPI.`, 'info');
                  return;
                }
                setResponseQueue((prev) =>
                  prev.map((q) => (q.id === id ? { ...q, status: 'REJECTED' } : q))
                );
                addAudit(`Dismissed SOAR proposal ${id}`, id, 'FLAGGED');
                pushToast(`SOAR proposal ${id} dismissed.`, 'info');
              }}
            />
          )}

          {activeSection === 'log-management' && (
            <LogManagementView
              alerts={alerts}
              dataOrigin={alertsOrigin}
              isLoading={isLoading}
              apiError={alertsError}
              onRetry={() => void synchronizeFromBackend(true, dashboardTimeRange)}
            />
          )}
          {activeSection === 'performance' && (
            <PerformanceView
              systemStatus={systemStatus}
              isLoading={isLoading}
              apiError={apiError}
              lastSuccessfulSync={lastSuccessfulSync}
              endpointStatuses={endpointStatuses}
              onRefreshHealth={() => void synchronizeFromBackend(true, dashboardTimeRange)}
            />
          )}
          {activeSection === 'audit-trail' && (
            <AuditTrailView
              entries={auditLog}
              dataOrigin={dataOrigin}
              authSupported={authSupported}
              isAuthenticated={Boolean(authSession) && authSupported}
              onOpenAuth={() => setAuthModalOpen(true)}
            />
          )}

          {activeSection === 'settings' && (
            <SettingsView
              theme={theme}
              onToggleTheme={toggleTheme}
              autoRefresh={autoRefresh}
              onToggleAutoRefresh={() => setAutoRefresh((prev) => !prev)}
              systemStatus={systemStatus}
              isLoading={isLoading}
              apiBaseUrl={apiBaseUrl}
              onSaveApiBaseUrl={(url) => {
                setRuntimeApiBaseUrl(url);
                setApiBaseUrl(url.trim());
                void synchronizeFromBackend(true, dashboardTimeRange);
              }}
              onTestHealth={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              authSession={authSession}
              authStatus={authStatus}
              authSupported={authSupported}
              mlSupported={mlSupported}
              mlTraining={mlTraining}
              onOpenAuth={() => setAuthModalOpen(true)}
              onTrainMlModel={() => void handleTrainMlModel()}
              onToast={pushToast}
            />
          )}
        </main>
      </div>

      <AuthModal
        open={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        authStatus={authStatus}
        authSession={authSession}
        onBootstrap={async (payload) => {
          const res = await bootstrapAdmin(payload);
          if (res.error || !res.data) {
            return res.error ?? 'Failed to bootstrap admin user.';
          }
          setAuthSession(res.data);
          pushToast(`Admin account @${res.data.user.username} active.`, 'primary');
          await synchronizeFromBackend(false, dashboardTimeRange);
          return null;
        }}
        onLogin={async (payload) => {
          const res = await loginUser(payload);
          if (res.error || !res.data) {
            return res.error ?? 'Authentication failed.';
          }
          setAuthSession(res.data);
          pushToast(`Signed in as @${res.data.user.username} (${res.data.user.role}).`, 'primary');
          await synchronizeFromBackend(false, dashboardTimeRange);
          return null;
        }}
        onLogout={() => {
          clearAuthSession();
          setAuthSession(null);
          pushToast('Signed out from active operator session.', 'info');
          void synchronizeFromBackend(false, dashboardTimeRange);
        }}
      />

      {/* Global Toast Stack */}
      {toasts.length > 0 && (
        <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 max-w-sm">
          {toasts.map((t) => (
            <div
              key={t.id}
              className={`flex items-center gap-2 px-4 py-3 rounded-lg bg-surface-card border shadow-2xl font-mono text-[11px] text-text-primary ${
                t.tone === 'warning'
                  ? 'border-severity-high'
                  : t.tone === 'critical'
                    ? 'border-severity-critical'
                    : 'border-primary'
              }`}
            >
              <span
                className={`material-symbols-outlined text-[18px] ${
                  t.tone === 'warning'
                    ? 'text-severity-high'
                    : t.tone === 'critical'
                      ? 'text-severity-critical'
                      : 'text-primary'
                }`}
              >
                info
              </span>
              <span>{t.message}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
