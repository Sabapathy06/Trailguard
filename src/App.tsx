import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AuthModal, AuthModalView } from './components/AuthModal';
import { ErrorBoundary } from './components/ErrorBoundary';
import { OnboardingTour } from './components/OnboardingTour';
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
  createUserApi,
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
  rollbackSoarActionApi,
  setRuntimeApiBaseUrl,
  subscribeToLiveEvents,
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
  StreamConnectionState,
  SystemStatus,
  ThreatAnalysis,
  TimeRangeFilter,
  ToastNotice,
} from './types/soc';
import {
  buildCapabilityMatrix,
  buildSystemEndpointStatuses,
  computeDashboardMetrics,
  computeRbacPermissions,
  deduplicateAlerts,
  formatDatabaseLabel,
} from './utils/socAnalytics';
import { loadOnboardingCompleted, saveOnboardingCompleted } from './utils/uxHelpers';
import { formatAuthErrorMessage, parseTokenExpiryDisplay } from './utils/authHelpers';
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
  streamState: 'disconnected',
  connectionState: 'disconnected',
  apiBaseUrl: getApiBaseUrl() || 'Not configured',
  latencyMs: null,
  dataOrigin: 'none',
  message: 'Checking FastAPI backend health...',
  error: null,
  lastChecked: 'Initial',
  tools: [
    { name: 'FastAPI Core API', status: 'disconnected', detail: 'Pending health probe' },
    { name: 'Backend Database', status: 'unavailable', detail: 'No backend data loaded' },
    { name: 'Event Ingestion Pipeline', status: 'disconnected', detail: 'Pending health probe' },
    { name: 'Incident Read API', status: 'disconnected', detail: 'Pending health probe' },
    { name: 'ML & AI Investigation Service', status: 'unavailable', detail: 'Not available' },
    { name: 'SOAR & Audit Ledger API', status: 'unavailable', detail: 'Pending health probe' },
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
  const [authSupported, setAuthSupported] = useState<boolean>(true);
  const [soarSupported, setSoarSupported] = useState<boolean>(false);
  const [authModalOpen, setAuthModalOpen] = useState<boolean>(false);
  const [authModalInitialView, setAuthModalInitialView] = useState<AuthModalView>('login');
  const [guideOpen, setGuideOpen] = useState<boolean>(false);
  const [onboardingCompleted, setOnboardingCompleted] = useState<boolean>(() =>
    loadOnboardingCompleted(getAuthSession()?.user.user_id)
  );
  const [mlTraining, setMlTraining] = useState<boolean>(false);
  const [hasMoreAlerts, setHasMoreAlerts] = useState<boolean>(false);
  const [loadingOlderAlerts, setLoadingOlderAlerts] = useState<boolean>(false);
  const [streamState, setStreamState] = useState<StreamConnectionState>('disconnected');
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditOk, setAuditOk] = useState<boolean | null>(null);
  const [alertsOk, setAlertsOk] = useState<boolean | null>(null);
  const [incidentsOk, setIncidentsOk] = useState<boolean | null>(null);

  const syncInFlightRef = useRef<boolean>(false);
  const alertsLimitRef = useRef<number>(500);
  const lastSyncedApiUrlRef = useRef<string>(getApiBaseUrl());
  const dashboardTimeRangeRef = useRef<TimeRangeFilter>(dashboardTimeRange);
  const alertsRef = useRef<AlertEvent[]>(alerts);
  const incidentsRef = useRef<Incident[]>(incidents);
  const backendMetricsRef = useRef<DashboardMetrics | null>(backendMetrics);
  const streamStateRef = useRef<StreamConnectionState>(streamState);

  useEffect(() => {
    dashboardTimeRangeRef.current = dashboardTimeRange;
  }, [dashboardTimeRange]);

  useEffect(() => {
    setOnboardingCompleted(loadOnboardingCompleted(authSession?.user.user_id));
  }, [authSession?.user.user_id]);

  const handleDismissOnboarding = useCallback(() => {
    saveOnboardingCompleted(true, authSession?.user.user_id);
    setOnboardingCompleted(true);
    setGuideOpen(false);
  }, [authSession?.user.user_id]);

  useEffect(() => {
    alertsRef.current = alerts;
  }, [alerts]);

  useEffect(() => {
    incidentsRef.current = incidents;
  }, [incidents]);

  useEffect(() => {
    backendMetricsRef.current = backendMetrics;
  }, [backendMetrics]);

  useEffect(() => {
    streamStateRef.current = streamState;
  }, [streamState]);

  const [toasts, setToasts] = useState<ToastNotice[]>([]);

  const mlSupported = Boolean(systemStatus.ml);
  const rbac = useMemo(
    () =>
      computeRbacPermissions({
        session: authSession,
        authSupported,
        backendConnected: systemStatus.connectionState === 'connected',
      }),
    [authSession, authSupported, systemStatus.connectionState]
  );
  const canMutateBackend = rbac.canAnalystMutate;
  const capabilities = useMemo(
    () =>
      buildCapabilityMatrix({
        health: systemStatus,
        authSupported,
        isAuthenticated: rbac.isAuthenticated,
        userRole: authSession?.user.role ?? null,
        alertsOk,
        incidentsOk,
        soarSupported,
        streamState,
      }),
    [systemStatus, authSupported, rbac.isAuthenticated, authSession?.user.role, alertsOk, incidentsOk, soarSupported, streamState]
  );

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

  const clearPrivilegedSessionState = useCallback(() => {
    clearAuthSession();
    setAuthSession(null);
    setResponseQueue([]);
    setAuditLog([]);
    setAuditOk(null);
    setAuditError(null);
    setOnboardingCompleted(loadOnboardingCompleted(undefined));
  }, []);

  const openAuthModal = useCallback((view: AuthModalView = 'login') => {
    setAuthModalInitialView(view);
    setAuthModalOpen(true);
  }, []);

  // Automatically clear expired sessions client-side for UX hygiene.
  // Backend still enforces token signature and expiration on every API call.
  useEffect(() => {
    if (!authSession?.token) return;
    const checkExpiry = () => {
      const info = parseTokenExpiryDisplay(authSession.token);
      if (info.isExpired) {
        clearPrivilegedSessionState();
        pushToast('Your session has expired. Please sign in again.', 'warning');
      }
    };
    checkExpiry();
    const timer = window.setInterval(checkExpiry, 30_000);
    return () => window.clearInterval(timer);
  }, [authSession?.token, clearPrivilegedSessionState, pushToast]);

  const synchronizeFromBackend = useCallback(
    async (
      showNotification = false,
      rangeOverride: TimeRangeFilter = dashboardTimeRangeRef.current,
      options?: { background?: boolean }
    ) => {
      const isBackground = Boolean(options?.background);
      if (isBackground && syncInFlightRef.current) {
        return;
      }
      syncInFlightRef.current = true;
      if (!isBackground) {
        setIsLoading(true);
      }

      const activeUrl = getApiBaseUrl();
      const urlChanged = activeUrl !== lastSyncedApiUrlRef.current;
      if (urlChanged) {
        lastSyncedApiUrlRef.current = activeUrl;
        alertsLimitRef.current = 500;
      }

      const isTransientFailure = (statusCode?: number) =>
        statusCode === undefined || statusCode >= 500;
      const isAuthFailure = (statusCode?: number) => statusCode === 401 || statusCode === 403;

      try {
        const storedSession = getAuthSession();
        const [health, alertsRes, incidentsRes, authStatusRes, soarRes, meRes] = await Promise.all([
          checkHealth(),
          fetchAllAlerts({ pageSize: 100, maxAlerts: alertsLimitRef.current }),
          fetchIncidents(),
          fetchAuthStatus(),
          fetchSoarQueueApi(),
          storedSession ? verifyAuthSession() : Promise.resolve(null),
        ]);

        if (meRes?.statusCode === 401) {
          clearPrivilegedSessionState();
          if (storedSession) {
            pushToast('Session expired or invalidated on server â€” please sign in again.', 'warning');
          }
        } else if (meRes?.dataOrigin === 'backend' && meRes.data && storedSession) {
          setAuthSession({ token: storedSession.token, user: meRes.data });
        } else {
          setAuthSession(getAuthSession());
        }

        const currentSession = getAuthSession();
        const canFetchAudit =
          currentSession?.user.role === 'admin' || currentSession?.user.role === 'analyst';
        const auditRes =
          health.connectionState === 'connected' && canFetchAudit
            ? await fetchAuditLogsApi()
            : null;
        if (auditRes?.statusCode === 401) {
          clearPrivilegedSessionState();
        }

        const authExplicitlyUnsupported =
          authStatusRes.statusCode === 404 || authStatusRes.statusCode === 405;
        const nextAuthSupported = !authExplicitlyUnsupported;
        const nextSoarSupported =
          health.connectionState === 'connected' &&
          (soarRes.dataOrigin === 'backend' ||
            soarRes.statusCode === 401 ||
            soarRes.statusCode === 403);

        if (authStatusRes.dataOrigin === 'backend') {
          setAuthStatus(authStatusRes.data);
        } else if (authExplicitlyUnsupported || urlChanged || !activeUrl) {
          setAuthStatus(null);
        }
        setAuthSupported(nextAuthSupported);
        setSoarSupported(nextSoarSupported);

        const preservedAlerts =
          !urlChanged && activeUrl ? alertsRef.current : [];
        const preservedIncidents =
          !urlChanged && activeUrl ? incidentsRef.current : [];
        const effectiveAlerts =
          alertsRes.dataOrigin === 'backend' ? alertsRes.data : preservedAlerts;
        const effectiveIncidents =
          incidentsRes.dataOrigin === 'backend' ? incidentsRes.data : preservedIncidents;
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

        const auditSucceeded = Boolean(auditRes && auditRes.dataOrigin === 'backend');
        setAuditOk(health.connectionState === 'connected' && currentSession ? auditSucceeded : null);
        setAuditError(
          auditRes && auditRes.dataOrigin !== 'backend' && auditRes.statusCode !== 401
            ? auditRes.error ?? 'Failed to load /api/audit.'
            : null
        );
        setAlertsOk(health.connectionState === 'connected' ? alertsRes.dataOrigin === 'backend' : null);
        setIncidentsOk(health.connectionState === 'connected' ? incidentsRes.dataOrigin === 'backend' : null);

        const nextEndpoints = buildSystemEndpointStatuses({
          health: { ...health, streamState: streamStateRef.current },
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
          auditOk: auditSucceeded,
          authAuthenticated: nextAuthSupported && Boolean(currentSession),
          lastSuccessfulSync: nextSyncStamp,
        });

        setEndpointStatuses(nextEndpoints);
        setSystemStatus({
          ...health,
          streamState: streamStateRef.current,
          lastSuccessfulSync: nextSyncStamp,
          endpoints: nextEndpoints,
        });
        if (metricsRes.dataOrigin === 'backend') {
          setBackendMetrics(metricsRes.data);
        } else if (urlChanged || !activeUrl || !isTransientFailure(metricsRes.statusCode)) {
          setBackendMetrics(null);
        }

        const canKeepLoadedAlerts =
          !urlChanged &&
          Boolean(activeUrl) &&
          alertsRef.current.length > 0 &&
          isTransientFailure(alertsRes.statusCode);
        const canKeepLoadedIncidents =
          !urlChanged &&
          Boolean(activeUrl) &&
          incidentsRef.current.length > 0 &&
          isTransientFailure(incidentsRes.statusCode);

        if (health.connectionState === 'connected') {
          if (soarRes.dataOrigin === 'backend') {
            setResponseQueue(soarRes.data);
          } else if (urlChanged || !activeUrl || isAuthFailure(soarRes.statusCode)) {
            setResponseQueue([]);
          }
          if (auditRes && auditRes.dataOrigin === 'backend') {
            setAuditLog(auditRes.data);
          } else if (!currentSession || urlChanged || !activeUrl || isAuthFailure(auditRes?.statusCode)) {
            setAuditLog([]);
          }

          if (alertsRes.dataOrigin === 'backend') {
            setAlerts(alertsRes.data);
            setAlertsOrigin('backend');
            setAlertsTotalCount(alertsRes.totalCount ?? alertsRes.data.length);
            setHasMoreAlerts(Boolean(alertsRes.hasMore));
            setAlertsError(alertsRes.error ?? null);
            setSelectedInvestigationId((prev) =>
              alertsRes.data.some((a) => a.event_id === prev)
                ? prev
                : (alertsRes.data[0]?.event_id ?? '')
            );
          } else if (canKeepLoadedAlerts) {
            setAlertsOrigin('backend');
            setAlertsError(
              alertsRes.error ?? 'Transient error refreshing /api/alerts; displaying last loaded alerts.'
            );
          } else {
            // Backend /health is connected, but /api/alerts failed (first load or 401/403): do not mix sample alerts
            setAlerts([]);
            setAlertsOrigin('backend');
            setAlertsTotalCount(0);
            setHasMoreAlerts(false);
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
          } else if (canKeepLoadedIncidents) {
            setIncidentsOrigin('backend');
            setIncidentsError(
              incidentsRes.error ?? 'Transient error refreshing /api/incidents; displaying last loaded incidents.'
            );
          } else {
            // Backend /health is connected, but /api/incidents failed: do not mix sample dossiers
            setIncidents([]);
            setIncidentsOrigin('backend');
            setIncidentsError(incidentsRes.error ?? 'Unable to load incidents from /api/incidents.');
            setSelectedIncidentId('');
          }
        } else {
          if (canKeepLoadedAlerts) {
            setAlertsOrigin('backend');
            setAlertsError(alertsRes.error ?? health.message);
          } else {
            setAlerts([]);
            setAlertsOrigin('none');
            setAlertsTotalCount(null);
            setHasMoreAlerts(false);
            setAlertsError(activeUrl ? (alertsRes.error ?? health.message) : null);
            setSelectedInvestigationId('');
          }

          if (canKeepLoadedIncidents) {
            setIncidentsOrigin('backend');
            setIncidentsError(incidentsRes.error ?? health.message);
          } else {
            setIncidents([]);
            setIncidentsOrigin('none');
            setIncidentsError(activeUrl ? (incidentsRes.error ?? health.message) : null);
            setSelectedIncidentId('');
          }

          if (urlChanged || !activeUrl || (alertsRef.current.length === 0 && incidentsRef.current.length === 0)) {
            setResponseQueue([]);
            setAuditLog([]);
          }
        }

        const hasLiveData =
          (health.connectionState === 'connected' &&
            (alertsRes.dataOrigin === 'backend' ||
              incidentsRes.dataOrigin === 'backend' ||
              metricsRes.dataOrigin === 'backend')) ||
          canKeepLoadedAlerts ||
          canKeepLoadedIncidents;
        const resolvedOrigin: DataOrigin = hasLiveData ? 'backend' : 'none';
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
              `Backend ${health.connectionState}; ${canKeepLoadedAlerts ? 'showing previously loaded telemetry.' : 'no live data is loaded.'}`,
              health.connectionState === 'unavailable' ? 'warning' : 'info'
            );
          }
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unexpected backend sync failure.';
        setApiError(message);
        setAlertsError(activeUrl ? message : null);
        setIncidentsError(activeUrl ? message : null);
        if (urlChanged || !activeUrl || alertsRef.current.length === 0) {
          setAlerts([]);
          setAlertsOrigin('none');
          setAlertsTotalCount(null);
          setHasMoreAlerts(false);
        }
        if (urlChanged || !activeUrl || incidentsRef.current.length === 0) {
          setIncidents([]);
          setIncidentsOrigin('none');
        }
        if (urlChanged || !activeUrl || (alertsRef.current.length === 0 && incidentsRef.current.length === 0)) {
          setDataOrigin('none');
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
    void synchronizeFromBackend(false, dashboardTimeRangeRef.current);
  }, [synchronizeFromBackend]);

  useEffect(() => {
    if (!autoRefresh) return;
    let currentStreamState: StreamConnectionState = 'disconnected';
    let pendingRefresh = false;
    let flushTimer: number | null = null;

    const triggerInstantSync = () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
        return;
      }
      if (syncInFlightRef.current) {
        pendingRefresh = true;
        return;
      }
      if (flushTimer) return;
      flushTimer = window.setTimeout(() => {
        flushTimer = null;
        pendingRefresh = false;
        void synchronizeFromBackend(false, dashboardTimeRangeRef.current, { background: true }).finally(() => {
          if (pendingRefresh && !syncInFlightRef.current) {
            pendingRefresh = false;
            void synchronizeFromBackend(false, dashboardTimeRangeRef.current, { background: true });
          }
        });
      }, 150);
    };

    const unsubscribe = subscribeToLiveEvents(
      () => triggerInstantSync(),
      undefined,
      {
        onStateChange: (nextState) => {
          currentStreamState = nextState;
          setStreamState(nextState);
        },
        onUnauthorized: () => {
          clearPrivilegedSessionState();
          pushToast('Session expired while connecting to live stream â€” please sign in again.', 'warning');
        },
        onForbidden: () => {
          pushToast('Access denied to real-time stream (HTTP 403) â€” check your role permissions.', 'warning');
        },
      }
    );

    const pollIfVisible = () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
        return;
      }
      // When SSE is live, only run a gentle 30s reconciliation; otherwise fall back to 10s polling.
      void synchronizeFromBackend(false, dashboardTimeRangeRef.current, { background: true });
    };

    let lastPoll = Date.now();
    const intervalId = window.setInterval(() => {
      const targetInterval = currentStreamState === 'connected' ? 30_000 : 10_000;
      if (Date.now() - lastPoll >= targetInterval) {
        lastPoll = Date.now();
        pollIfVisible();
      }
    }, 5_000);

    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        lastPoll = Date.now();
        pollIfVisible();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      unsubscribe();
      if (flushTimer) window.clearTimeout(flushTimer);
      window.clearInterval(intervalId);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [autoRefresh, synchronizeFromBackend, authSession?.token, apiBaseUrl, pushToast, clearPrivilegedSessionState]);

  const handleLoadOlderAlerts = useCallback(async () => {
    if (loadingOlderAlerts) return;
    setLoadingOlderAlerts(true);
    try {
      const currentCount = alertsRef.current.length;
      const olderRes = await fetchAllAlerts({
        pageSize: 100,
        offset: currentCount,
        maxAlerts: 500,
      });
      if (olderRes.dataOrigin === 'backend') {
        alertsLimitRef.current = Math.max(alertsLimitRef.current, currentCount + olderRes.data.length);
        setAlerts((prev) => deduplicateAlerts(prev, olderRes.data));
        if (olderRes.totalCount !== undefined) {
          setAlertsTotalCount(olderRes.totalCount);
        }
        setHasMoreAlerts(Boolean(olderRes.hasMore));
        if (olderRes.data.length === 0) {
          pushToast('All stored backend alerts are already loaded.', 'info');
        } else {
          pushToast(`Loaded ${olderRes.data.length} older alert(s).`, 'primary');
        }
      } else if (olderRes.error) {
        pushToast(olderRes.error, 'warning');
      }
    } finally {
      setLoadingOlderAlerts(false);
    }
  }, [loadingOlderAlerts, pushToast]);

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
    const activeSession = getAuthSession();
    const canFetchAudit =
      activeSession?.user.role === 'admin' || activeSession?.user.role === 'analyst';
    const [soarRes, auditRes] = await Promise.all([
      fetchSoarQueueApi(),
      canFetchAudit ? fetchAuditLogsApi() : Promise.resolve(null),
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
        fetchAllAlerts({ pageSize: 100, maxAlerts: alertsLimitRef.current }).then((r) => {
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
        fetchAllAlerts({ pageSize: 100, maxAlerts: alertsLimitRef.current }).then((r) => {
          if (r.dataOrigin === 'backend') setAlerts(r.data);
        }),
        refreshLiveAuditAndSoar(),
      ]);
      pushToast(
        `${alertId} marked false positive and saved in ${formatDatabaseLabel(systemStatus.databaseBackend)}.`,
        'info'
      );
    }
  };

  const handleCreateManualIncident = async (payload: {
    shortTitle: string;
    primaryHost: string;
    severity: Severity;
    tactic: string;
    description?: string;
    linked_event_id?: string;
    linked_alert_id?: string;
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
      linked_event_id: payload.linked_event_id,
      linked_alert_id: payload.linked_alert_id,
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
    pushToast(
      `Created live incident ${res.data.incident_id} in ${formatDatabaseLabel(systemStatus.databaseBackend)}.`,
      'primary'
    );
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
          fetchAllAlerts({ pageSize: 100, maxAlerts: alertsLimitRef.current }).then((r) => {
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
          fetchAllAlerts({ pageSize: 100, maxAlerts: alertsLimitRef.current }).then((r) => {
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
        onOpenGuide={() => setGuideOpen(true)}
      />

      <div className="lg:pl-64">
        <TopHeader
          activeSection={activeSection}
          systemStatus={systemStatus}
          dataOrigin={dataOrigin}
          streamState={streamState}
          lastSuccessfulSync={lastSuccessfulSync}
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
          onOpenGuide={() => setGuideOpen(true)}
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
            pushToast(`Filtered alerts by host: ${hostname}`, 'info');
          }}
        />

        <main className="relative pt-16 bg-surface-container-lowest min-h-screen">
          <ErrorBoundary
            key={activeSection}
            scope="route"
            routeLabel={activeSection.replace(/-/g, ' ')}
            onReturnToDashboard={() => setActiveSection('dashboard')}
          >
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
              authSupported={authSupported}
              onOpenAuth={() => setAuthModalOpen(true)}
              onInspectAlert={(alertId) => {
                setSelectedInvestigationId(alertId);
                setActiveSection('ai-investigation');
              }}
              capabilities={capabilities}
              lastSuccessfulSync={lastSuccessfulSync}
              userName={authSession?.user.display_name ?? null}
              userRole={authSession?.user.role ?? null}
              onOpenGuide={() => setGuideOpen(true)}
              onboardingCompleted={onboardingCompleted}
              onDismissOnboarding={handleDismissOnboarding}
            />
          )}

          {activeSection === 'threat-detection' && (
            <AlertsView
              alerts={alerts}
              systemStatus={systemStatus}
              dataOrigin={alertsOrigin}
              totalCount={alertsTotalCount}
              hasMoreAlerts={hasMoreAlerts}
              loadingOlderAlerts={loadingOlderAlerts}
              onLoadOlderAlerts={() => void handleLoadOlderAlerts()}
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
              authSupported={authSupported}
              canMutateBackend={canMutateBackend}
              onOpenAuth={() => setAuthModalOpen(true)}
              onToast={pushToast}
            />
          )}

          {activeSection === 'incidents' && (
            <IncidentsView
              incidents={incidents}
              alerts={alerts}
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
              rbac={rbac}
              onOpenAuth={() => setAuthModalOpen(true)}
              onApprove={async (id) => {
                if (systemStatus.connectionState !== 'connected') {
                  const error = 'Connect the backend before approving a SOAR proposal.';
                  pushToast(error, 'warning');
                  return { ok: false, error };
                }
                if (!rbac.canApproveOrRejectSoar) {
                  const error = 'Admin role is required to approve containment actions.';
                  pushToast(error, 'warning');
                  setAuthModalOpen(true);
                  return { ok: false, error };
                }
                const res = await approveSoarActionApi(id);
                if (res.error) {
                  pushToast(res.error, 'warning');
                  return { ok: false, error: res.error };
                }
                await refreshLiveAuditAndSoar();
                pushToast(
                  res.data?.status === 'EXECUTED'
                    ? `Live containment executed for ${id} via Wazuh Active Response.`
                    : `Recorded dry-run approval for ${id} in FastAPI /api/soar.`,
                  'primary'
                );
                return { ok: true };
              }}
              onReject={async (id) => {
                if (systemStatus.connectionState !== 'connected') {
                  const error = 'Connect the backend before rejecting a SOAR proposal.';
                  pushToast(error, 'warning');
                  return { ok: false, error };
                }
                if (!rbac.canApproveOrRejectSoar) {
                  const error = 'Admin role is required to reject containment proposals.';
                  pushToast(error, 'warning');
                  setAuthModalOpen(true);
                  return { ok: false, error };
                }
                const res = await rejectSoarActionApi(id);
                if (res.error) {
                  pushToast(res.error, 'warning');
                  return { ok: false, error: res.error };
                }
                await refreshLiveAuditAndSoar();
                pushToast(`SOAR proposal ${id} rejected in FastAPI.`, 'info');
                return { ok: true };
              }}
              onRollback={async (id) => {
                if (systemStatus.connectionState !== 'connected' || !rbac.canRollbackSoar) {
                  const error = 'Admin session required to roll back containment actions.';
                  pushToast(error, 'warning');
                  setAuthModalOpen(true);
                  return { ok: false, error };
                }
                const res = await rollbackSoarActionApi(id);
                if (res.error) {
                  pushToast(res.error, 'warning');
                  return { ok: false, error: res.error };
                }
                await refreshLiveAuditAndSoar();
                pushToast(`Confirmed rollback of containment ${id} from backend.`, 'info');
                return { ok: true };
              }}
            />
          )}

          {activeSection === 'log-management' && (
            <LogManagementView
              alerts={alerts}
              dataOrigin={alertsOrigin}
              isLoading={isLoading}
              apiError={alertsError}
              authSupported={authSupported}
              onOpenAuth={() => setAuthModalOpen(true)}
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
              capabilities={capabilities}
              onRefreshHealth={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              canMutate={rbac.canRunBenchmarks}
              onToast={(msg, tone) =>
                pushToast(msg, tone === 'success' ? 'primary' : tone === 'error' ? 'warning' : (tone ?? 'info'))
              }
            />
          )}
          {activeSection === 'audit-trail' && (
            <AuditTrailView
              entries={auditLog}
              dataOrigin={dataOrigin}
              databaseBackend={systemStatus.databaseBackend}
              authSupported={authSupported}
              isAuthenticated={rbac.isAuthenticated}
              canReadAudit={rbac.canReadAudit}
              auditError={auditError}
              onRetry={() => void synchronizeFromBackend(true, dashboardTimeRange)}
              onOpenAuth={() => setAuthModalOpen(true)}
            />
          )}

          {activeSection === 'restricted-folders' && (
            <RestrictedFoldersView
              systemStatus={systemStatus}
              authSession={authSession}
              authSupported={authSupported}
              onOpenAuth={() => setAuthModalOpen(true)}
              onInstantAlert={(alert) => {
                setAlerts((prev) => deduplicateAlerts([alert], prev));
                setSelectedInvestigationId(alert.event_id);
              }}
              onRefreshAudit={refreshLiveAuditAndSoar}
              onNavigateAlerts={() => setActiveSection('threat-detection')}
              onToast={pushToast}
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
              rbac={rbac}
              mlSupported={mlSupported}
              mlTraining={mlTraining}
              onOpenAuth={(view) => openAuthModal(view ?? 'login')}
              onLogout={() => {
                clearPrivilegedSessionState();
                pushToast('Signed out from active operator session.', 'info');
                void synchronizeFromBackend(false, dashboardTimeRange);
              }}
              onCreateUser={async (payload) => {
                if (systemStatus.connectionState !== 'connected' || !rbac.canAdminMutate) {
                  return {
                    ok: false,
                    error: 'Administrator privileges are required to create user accounts.',
                  };
                }
                const res = await createUserApi(payload);
                if (res.error || !res.data) {
                  return {
                    ok: false,
                    error: formatAuthErrorMessage(res.statusCode, res.error, 'create-user'),
                  };
                }
                pushToast(
                  `Created account @${res.data.username} (${res.data.role}).`,
                  'primary'
                );
                await refreshLiveAuditAndSoar();
                return { ok: true, user: res.data };
              }}
              onTrainMlModel={() => void handleTrainMlModel()}
              onToast={pushToast}
            />
          )}
          </ErrorBoundary>
        </main>
      </div>

      <AuthModal
        open={authModalOpen}
        onClose={() => {
          setAuthModalOpen(false);
          setAuthModalInitialView('login');
        }}
        authStatus={authStatus}
        authSession={authSession}
        authSupported={authSupported}
        initialView={authModalInitialView}
        onBootstrap={async (payload) => {
          const res = await bootstrapAdmin(payload);
          if (res.error || !res.data) {
            return formatAuthErrorMessage(res.statusCode, res.error, 'bootstrap');
          }
          setAuthSession(res.data);
          setOnboardingCompleted(loadOnboardingCompleted(res.data.user.user_id));
          pushToast(`Admin account @${res.data.user.username} active.`, 'primary');
          await synchronizeFromBackend(false, dashboardTimeRange);
          return null;
        }}
        onLogin={async (payload) => {
          const res = await loginUser(payload);
          if (res.error || !res.data) {
            return formatAuthErrorMessage(res.statusCode, res.error, 'login');
          }
          setAuthSession(res.data);
          setOnboardingCompleted(loadOnboardingCompleted(res.data.user.user_id));
          pushToast(`Signed in as @${res.data.user.username} (${res.data.user.role}).`, 'primary');
          await synchronizeFromBackend(false, dashboardTimeRange);
          return null;
        }}
        onLogout={() => {
          clearPrivilegedSessionState();
          pushToast('Signed out from active operator session.', 'info');
          void synchronizeFromBackend(false, dashboardTimeRange);
        }}
      />

      <OnboardingTour
        open={guideOpen}
        onClose={(markCompleted) => {
          setGuideOpen(false);
          if (markCompleted) {
            handleDismissOnboarding();
          }
        }}
        onNavigate={(section) => {
          setActiveSection(section);
          setGuideOpen(false);
        }}
      />

      {/* Global Toast Stack */}
      {toasts.length > 0 && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 max-w-sm"
        >
          {toasts.map((t) => (
            <div
              key={t.id}
              className={`flex items-center gap-2 px-4 py-3 rounded-lg bg-surface-card border shadow-2xl text-[12px] text-text-primary ${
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

