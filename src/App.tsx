import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AuthModal } from './components/AuthModal';
import { Sidebar } from './components/Sidebar';
import { TopHeader } from './components/TopHeader';
import {
  addIncidentNoteApi,
  analyzeEvent,
  approveSoarActionApi,
  bootstrapAdmin,
  checkHealth,
  clearAuthSession,
  createIncidentApi,
  createSoarProposalApi,
  fetchAllAlerts,
  fetchAuditLogsApi,
  fetchAuthStatus,
  fetchIncidents,
  fetchMetrics,
  fetchSoarQueueApi,
  getApiBaseUrl,
  getAuthSession,
  loginUser,
  rejectSoarActionApi,
  setRuntimeApiBaseUrl,
  trainMlModelApi,
  updateAlertStatusApi,
  updateIncidentApi,
  verifyAuthSession,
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
import { RestrictedFoldersView } from './views/RestrictedFoldersView';
import {
  AuditTrailView,
  LogManagementView,
  PerformanceView,
  ResponseQueueView,
  SettingsView,
} from './views/OperationsViews';

const INITIAL_SYSTEM_STATUS: SystemStatus = {
  service_name: 'TrailGuard FastAPI Backend',
  connection_status: 'disconnected',
  last_updated: 'Pending initial check',
  lastSuccessfulSync: null,
  connectionState: 'disconnected',
  apiBaseUrl: getApiBaseUrl() || 'Not configured',
  latencyMs: null,
  dataOrigin: 'none',
  message: 'Checking FastAPI backend health...',
  error: null,
  lastChecked: 'Initial',
  tools: [
    { name: 'FastAPI Core API', status: 'disconnected', detail: 'Pending health probe' },
    { name: 'SQLite Telemetry Store', status: 'unavailable', detail: 'No backend data loaded' },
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
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [systemStatus, setSystemStatus] = useState<SystemStatus>(INITIAL_SYSTEM_STATUS);
  const [dataOrigin, setDataOrigin] = useState<DataOrigin>('none');
  const [alertsOrigin, setAlertsOrigin] = useState<DataOrigin>('none');
  const [incidentsOrigin, setIncidentsOrigin] = useState<DataOrigin>('none');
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

  const [alerts, setAlerts] = useState<AlertEvent[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [backendMetrics, setBackendMetrics] = useState<DashboardMetrics | null>(null);
  const [responseQueue, setResponseQueue] = useState<ResponseQueueItem[]>([]);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);

  const [alertSeverityFilter, setAlertSeverityFilter] = useState<Severity | 'all'>('all');
  const [alertSearchQuery, setAlertSearchQuery] = useState<string>('');
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [selectedInvestigationId, setSelectedInvestigationId] = useState<string>('');

  const [authSession, setAuthSession] = useState<AuthSession | null>(() => getAuthSession());
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [authSupported, setAuthSupported] = useState<boolean>(() => Boolean(getApiBaseUrl()));
  const [soarSupported, setSoarSupported] = useState<boolean>(false);
  const [authModalOpen, setAuthModalOpen] = useState<boolean>(false);
  const [mlTraining, setMlTraining] = useState<boolean>(false);
  const [loadingMoreAlerts, setLoadingMoreAlerts] = useState<boolean>(false);

  const [toasts, setToasts] = useState<ToastNotice[]>([]);

  const alertsRef = useRef<AlertEvent[]>([]);
  const incidentsRef = useRef<Incident[]>([]);
  const dashboardTimeRangeRef = useRef<TimeRangeFilter>(dashboardTimeRange);
  const syncInFlightRef = useRef<boolean>(false);
  const alertsCapRef = useRef<number>(500);

  useEffect(() => {
    alertsRef.current = alerts;
  }, [alerts]);

  useEffect(() => {
    incidentsRef.current = incidents;
  }, [incidents]);

  useEffect(() => {
    dashboardTimeRangeRef.current = dashboardTimeRange;
  }, [dashboardTimeRange]);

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

  const synchronizeFromBackend = useCallback(
    async (
      showNotification = false,
      rangeOverride: TimeRangeFilter = dashboardTimeRangeRef.current,
      options?: { background?: boolean; resetExisting?: boolean }
    ) => {
      const isBackground = Boolean(options?.background);
      const resetExisting = Boolean(options?.resetExisting);

      if (isBackground && syncInFlightRef.current) {
        return;
      }
      syncInFlightRef.current = true;

      if (!isBackground) {
        setIsLoading(true);
      }

      if (resetExisting) {
        alertsCapRef.current = 500;
        alertsRef.current = [];
        incidentsRef.current = [];
        setAlerts([]);
        setIncidents([]);
        setAlertsTotalCount(null);
        setResponseQueue([]);
        setAuditLog([]);
      }

      try {
        const configuredBaseUrl = getApiBaseUrl();
        let currentSession = getAuthSession();

        // Validate restored/active bearer session so expired tokens don't silently cause 401 loops
        if (configuredBaseUrl && currentSession) {
          const meRes = await verifyAuthSession();
          if (meRes.statusCode === 401) {
            clearAuthSession();
            setAuthSession(null);
            currentSession = null;
            pushToast('Your operator session expired — please sign in again.', 'warning');
          }
        }

        const [health, alertsRes, incidentsRes, authStatusRes, soarRes] = await Promise.all([
          checkHealth(),
          fetchAllAlerts({ pageSize: 100, maxAlerts: alertsCapRef.current }),
          fetchIncidents(),
          fetchAuthStatus(),
          fetchSoarQueueApi(),
        ]);

        // Also clear session if a protected read explicitly rejected the bearer token
        if (
          currentSession &&
          (alertsRes.statusCode === 401 || incidentsRes.statusCode === 401)
        ) {
          clearAuthSession();
          setAuthSession(null);
          currentSession = null;
          pushToast('Session token rejected by backend — please sign in again.', 'warning');
        }

        const auditRes =
          health.connectionState === 'connected' && currentSession
            ? await fetchAuditLogsApi()
            : null;

        // Only mark auth unsupported when no API URL is configured OR /api/auth/status explicitly returns 404/405.
        // Transient timeouts or cold-start disconnects keep Sign In visible and retryable.
        const authExplicitlyUnsupported =
          health.connectionState === 'connected' &&
          (authStatusRes.statusCode === 404 || authStatusRes.statusCode === 405);
        const nextAuthSupported = !configuredBaseUrl
          ? false
          : authStatusRes.dataOrigin === 'backend'
            ? true
            : authExplicitlyUnsupported
              ? false
              : true;

        const nextSoarSupported =
          health.connectionState === 'connected' && soarRes.dataOrigin === 'backend';

        if (authStatusRes.dataOrigin === 'backend') {
          setAuthStatus(authStatusRes.data);
        } else if (!configuredBaseUrl || authExplicitlyUnsupported) {
          setAuthStatus(null);
        }
        setAuthSupported(nextAuthSupported);
        setSoarSupported(nextSoarSupported);

        const existingAlerts = resetExisting ? [] : alertsRef.current;
        const existingIncidents = resetExisting ? [] : incidentsRef.current;
        const alertsAuthDenied = alertsRes.statusCode === 401 || alertsRes.statusCode === 403;
        const incidentsAuthDenied =
          incidentsRes.statusCode === 401 || incidentsRes.statusCode === 403;

        const preserveExistingAlerts =
          Boolean(configuredBaseUrl) &&
          !resetExisting &&
          !alertsAuthDenied &&
          existingAlerts.length > 0;
        const preserveExistingIncidents =
          Boolean(configuredBaseUrl) &&
          !resetExisting &&
          !incidentsAuthDenied &&
          existingIncidents.length > 0;

        const effectiveAlerts =
          alertsRes.dataOrigin === 'backend'
            ? alertsRes.data
            : preserveExistingAlerts
              ? existingAlerts
              : [];
        const effectiveIncidents =
          incidentsRes.dataOrigin === 'backend'
            ? incidentsRes.data
            : preserveExistingIncidents
              ? existingIncidents
              : [];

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
          alertsOk:
            health.connectionState === 'connected' ? alertsRes.dataOrigin === 'backend' : null,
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
        if (metricsRes.dataOrigin === 'backend') {
          setBackendMetrics(metricsRes.data);
        } else if (!preserveExistingAlerts && !preserveExistingIncidents) {
          setBackendMetrics(null);
        }

        if (health.connectionState === 'connected') {
          if (soarRes.dataOrigin === 'backend') {
            setResponseQueue(soarRes.data);
          } else if (soarRes.statusCode === 404 || soarRes.statusCode === 401) {
            setResponseQueue([]);
          }
          if (auditRes && auditRes.dataOrigin === 'backend') {
            setAuditLog(auditRes.data);
          } else if (!currentSession || auditRes?.statusCode === 401 || auditRes?.statusCode === 404) {
            setAuditLog([]);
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
          } else if (preserveExistingAlerts) {
            // Keep already-loaded backend alerts visible during transient poll timeouts/errors
            setAlertsOrigin('backend');
            setAlertsError(
              `${alertsRes.error ?? 'Unable to refresh /api/alerts'} · Showing last synced alerts.`
            );
          } else {
            setAlerts([]);
            setAlertsOrigin('backend');
            setAlertsTotalCount(0);
            setAlertsError(
              alertsAuthDenied
                ? 'Sign in required to read live alerts from /api/alerts.'
                : (alertsRes.error ?? 'Unable to load alerts from /api/alerts.')
            );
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
          } else if (preserveExistingIncidents) {
            setIncidentsOrigin('backend');
            setIncidentsError(
              `${incidentsRes.error ?? 'Unable to refresh /api/incidents'} · Showing last synced incidents.`
            );
          } else {
            setIncidents([]);
            setIncidentsOrigin('backend');
            setIncidentsError(
              incidentsAuthDenied
                ? 'Sign in required to read live incidents from /api/incidents.'
                : (incidentsRes.error ?? 'Unable to load incidents from /api/incidents.')
            );
            setSelectedIncidentId('');
          }
        } else {
          if (preserveExistingAlerts) {
            setAlertsOrigin('backend');
            setAlertsError(
              `${alertsRes.error ?? health.message} · Showing last synced alerts; retrying automatically.`
            );
          } else {
            setAlerts([]);
            setAlertsOrigin('none');
            setAlertsTotalCount(null);
            setAlertsError(configuredBaseUrl ? (alertsRes.error ?? health.message) : null);
            setSelectedInvestigationId('');
          }

          if (preserveExistingIncidents) {
            setIncidentsOrigin('backend');
            setIncidentsError(
              `${incidentsRes.error ?? health.message} · Showing last synced incidents; retrying automatically.`
            );
          } else {
            setIncidents([]);
            setIncidentsOrigin('none');
            setIncidentsError(configuredBaseUrl ? (incidentsRes.error ?? health.message) : null);
            setSelectedIncidentId('');
          }

          if (!configuredBaseUrl) {
            setResponseQueue([]);
            setAuditLog([]);
          }
        }

        const resolvedOrigin: DataOrigin =
          (health.connectionState === 'connected' &&
            (alertsRes.dataOrigin === 'backend' ||
              incidentsRes.dataOrigin === 'backend' ||
              metricsRes.dataOrigin === 'backend')) ||
          preserveExistingAlerts ||
          preserveExistingIncidents
            ? 'backend'
            : 'none';
        setDataOrigin(resolvedOrigin);

        const errorMessages = [alertsRes.error, incidentsRes.error, metricsRes.error].filter(
          (msg): msg is string => Boolean(msg)
        );
        setApiError(errorMessages.length > 0 ? errorMessages[0] : null);

        if (showNotification) {
          if (health.connectionState === 'connected' && errorMessages.length === 0) {
            pushToast(`Connected to FastAPI backend (${health.latencyMs}ms).`, 'primary');
          } else if (health.connectionState === 'connected') {
            pushToast(`Backend connected with partial errors: ${errorMessages[0]}`, 'warning');
          } else {
            pushToast(
              preserveExistingAlerts
                ? `Backend temporarily unreachable; keeping last synced alerts.`
                : `Backend ${health.connectionState}; no live data is loaded.`,
              health.connectionState === 'unavailable' ? 'warning' : 'info'
            );
          }
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unexpected backend sync failure.';
        setApiError(message);
        if (alertsRef.current.length === 0) {
          setAlertsError(getApiBaseUrl() ? message : null);
          setAlerts([]);
          setAlertsOrigin('none');
          setAlertsTotalCount(null);
          setDataOrigin('none');
        } else {
          setAlertsError(`${message} · Showing last synced alerts.`);
        }
        if (incidentsRef.current.length === 0) {
          setIncidents([]);
          setIncidentsOrigin('none');
          setIncidentsError(getApiBaseUrl() ? message : null);
        } else {
          setIncidentsError(`${message} · Showing last synced incidents.`);
        }
        if (showNotification) {
          pushToast(`Sync error (${message}); live data was not refreshed.`, 'warning');
        }
      } finally {
        syncInFlightRef.current = false;
        if (!isBackground) {
          setIsLoading(false);
        }
      }
    },
    [pushToast]
  );

  useEffect(() => {
    void synchronizeFromBackend(false, '7d');
  }, [synchronizeFromBackend]);

  // Real background auto-refresh polling (every 10s while tab is visible)
  useEffect(() => {
    if (!autoRefresh || !apiBaseUrl) {
      return;
    }

    const POLL_INTERVAL_MS = 10000;
    const intervalId = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void synchronizeFromBackend(false, dashboardTimeRangeRef.current, { background: true });
      }
    }, POLL_INTERVAL_MS);

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        void synchronizeFromBackend(false, dashboardTimeRangeRef.current, { background: true });
      }
    };
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      window.clearInterval(intervalId);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [autoRefresh, apiBaseUrl, synchronizeFromBackend]);

  const handleLoadMoreAlerts = useCallback(async () => {
    if (loadingMoreAlerts || systemStatus.connectionState !== 'connected') {
      return;
    }
    setLoadingMoreAlerts(true);
    try {
      const nextCap = Math.max(alertsCapRef.current + 200, alertsRef.current.length + 200);
      alertsCapRef.current = nextCap;
      const res = await fetchAllAlerts({ pageSize: 100, maxAlerts: nextCap });
      if (res.dataOrigin === 'backend') {
        setAlerts(res.data);
        setAlertsTotalCount(res.totalCount ?? res.data.length);
        pushToast(`Loaded ${res.data.length.toLocaleString()} alerts from backend.`, 'primary');
      } else if (res.error) {
        pushToast(res.error, 'warning');
      }
    } finally {
      setLoadingMoreAlerts(false);
    }
  }, [loadingMoreAlerts, systemStatus.connectionState, pushToast]);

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
    if (systemStatus.connectionState !== 'connected') {
      pushToast('Connect the backend before changing live alert status.', 'warning');
      return;
    }
    const target = alerts.find((a) => a.event_id === alertId);
    if (!target) return;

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
        fetchAllAlerts({ pageSize: 100, maxAlerts: alertsCapRef.current }).then((r) => {
          if (r.dataOrigin === 'backend') {
            setAlerts(r.data);
            setAlertsTotalCount(r.totalCount ?? r.data.length);
          }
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
        fetchAllAlerts({ pageSize: 100, maxAlerts: alertsCapRef.current }).then((r) => {
          if (r.dataOrigin === 'backend') {
            setAlerts(r.data);
            setAlertsTotalCount(r.totalCount ?? r.data.length);
          }
        }),
        refreshLiveAuditAndSoar(),
      ]);
      pushToast(`${alertId} marked false positive and persisted in SQLite.`, 'info');
    }
  };

  const handleCreateManualIncident = async (payload: {
    shortTitle: string;
    primaryHost: string;
    severity: Severity;
    tactic: string;
    description?: string;
  }) => {
    if (systemStatus.connectionState !== 'connected') {
      pushToast('Connect the backend before creating a persistent incident.', 'warning');
      return;
    }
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
        if (r.dataOrigin === 'backend') setIncidents(r.data);
      }),
      refreshLiveAuditAndSoar(),
    ]);
    setSelectedIncidentId(res.data.id);
    pushToast(`Created live incident ${res.data.incident_id} in SQLite.`, 'primary');
  };

  const handleUpdateIncidentStatus = async (id: string, nextStatus: IncidentStatus) => {
    if (systemStatus.connectionState !== 'connected') {
      pushToast('Connect the backend before updating a persistent incident.', 'warning');
      return;
    }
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
  };

  const handleAddIncidentNote = async (incidentId: string, content: string) => {
    if (systemStatus.connectionState !== 'connected') {
      pushToast('Connect the backend before saving an incident note.', 'warning');
      return;
    }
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
    if (systemStatus.connectionState !== 'connected') {
      pushToast('Connect the backend before running persistent triage actions.', 'warning');
      return;
    }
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
          fetchAllAlerts({ pageSize: 100, maxAlerts: alertsCapRef.current }).then((r) => {
            if (r.dataOrigin === 'backend') {
              setAlerts(r.data);
              setAlertsTotalCount(r.totalCount ?? r.data.length);
            }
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
          fetchAllAlerts({ pageSize: 100, maxAlerts: alertsCapRef.current }).then((r) => {
            if (r.dataOrigin === 'backend') {
              setAlerts(r.data);
              setAlertsTotalCount(r.totalCount ?? r.data.length);
            }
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
              onInspectAlert={(alertId) => {
                setSelectedInvestigationId(alertId);
                setActiveSection('ai-investigation');
              }}
              onQuickAction={(alertId, action) => void handleAlertQuickAction(alertId, action)}
              onRetry={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              onLoadMoreAlerts={() => void handleLoadMoreAlerts()}
              loadingMoreAlerts={loadingMoreAlerts}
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
                if (systemStatus.connectionState !== 'connected') {
                  pushToast('Connect the backend before staging a persistent SOAR proposal.', 'warning');
                  return;
                }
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
              }}
              onQueueIsolation={async (inc) => {
                if (systemStatus.connectionState !== 'connected') {
                  pushToast('Connect the backend before staging a persistent isolation proposal.', 'warning');
                  return;
                }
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

          {activeSection === 'response-queue' && (
            <ResponseQueueView
              queue={responseQueue}
              systemStatus={systemStatus}
              soarSupported={soarSupported}
              authSupported={authSupported}
              canMutateBackend={canMutateBackend}
              onOpenAuth={() => setAuthModalOpen(true)}
              onApprove={async (id) => {
                if (systemStatus.connectionState !== 'connected') {
                  pushToast('Connect the backend before approving a persistent SOAR proposal.', 'warning');
                  return;
                }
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
              }}
              onReject={async (id) => {
                if (systemStatus.connectionState !== 'connected') {
                  pushToast('Connect the backend before rejecting a persistent SOAR proposal.', 'warning');
                  return;
                }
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
              }}
            />
          )}

          {activeSection === 'restricted-folders' && (
            <RestrictedFoldersView
              systemStatus={systemStatus}
              authSession={authSession}
              authSupported={authSupported}
              onOpenAuth={() => setAuthModalOpen(true)}
              onInstantAlert={(alert) => {
                setAlerts((prev) => {
                  const deduped = prev.filter((item) => item.event_id !== alert.event_id);
                  return [alert, ...deduped];
                });
                setAlertsOrigin('backend');
                setAlertsTotalCount((prev) => (prev !== null ? prev + 1 : 1));
                void synchronizeFromBackend(false, dashboardTimeRange, { background: true });
              }}
              onRefreshAudit={() => refreshLiveAuditAndSoar()}
              onNavigateAlerts={() => setActiveSection('threat-detection')}
              onToast={pushToast}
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
                void synchronizeFromBackend(true, dashboardTimeRange, { resetExisting: true });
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
        authSupported={authSupported}
        backendConnected={systemStatus.connectionState === 'connected'}
        apiConfigured={Boolean(apiBaseUrl)}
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
          void synchronizeFromBackend(false, dashboardTimeRange, { resetExisting: true });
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
