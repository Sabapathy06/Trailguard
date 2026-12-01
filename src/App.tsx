import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Sidebar } from './components/Sidebar';
import { TopHeader } from './components/TopHeader';
import {
  INITIAL_ALERTS,
  INITIAL_AUDIT_LOG,
  INITIAL_INCIDENTS,
  INITIAL_RESPONSE_QUEUE,
} from './data/mockSocData';
import {
  analyzeEvent,
  checkHealth,
  fetchAlerts,
  fetchIncidents,
  fetchMetrics,
  getApiBaseUrl,
  ingestEvent,
  setRuntimeApiBaseUrl,
} from './services/trailguardApi';
import {
  AlertEvent,
  AuditEntry,
  DashboardMetrics,
  DataOrigin,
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
import { computeDashboardMetrics } from './utils/socAnalytics';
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
  connectionState: 'disconnected',
  apiBaseUrl: getApiBaseUrl() || 'Not configured (Sample fallback active)',
  latencyMs: null,
  dataOrigin: 'sample',
  message: 'Checking FastAPI backend health...',
  lastChecked: 'Initial',
  tools: [
    { name: 'FastAPI Core API', status: 'disconnected', detail: 'Pending health probe' },
    { name: 'Telemetry Ingestor', status: 'unavailable', detail: 'Sample dataset active' },
    { name: 'AI Investigation Engine', status: 'unavailable', detail: 'Sample synthesis active' },
    { name: 'SOAR Execution Bridge', status: 'unavailable', detail: 'Proposals staged locally' },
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
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [apiError, setApiError] = useState<string | null>(null);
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

  const [toasts, setToasts] = useState<ToastNotice[]>([]);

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
        const [health, alertsRes, incidentsRes] = await Promise.all([
          checkHealth(),
          fetchAlerts(),
          fetchIncidents(),
        ]);

        const metricsRes = await fetchMetrics(alertsRes.data, incidentsRes.data, rangeOverride);

        setSystemStatus(health);
        setAlerts(alertsRes.data);
        setIncidents(incidentsRes.data);
        setBackendMetrics(metricsRes.dataOrigin === 'backend' ? metricsRes.data : null);

        const resolvedOrigin: DataOrigin =
          health.connectionState === 'connected' && alertsRes.dataOrigin === 'backend'
            ? 'backend'
            : 'sample';
        setDataOrigin(resolvedOrigin);
        setApiError(alertsRes.error ?? incidentsRes.error ?? metricsRes.error ?? null);

        if (showNotification) {
          if (health.connectionState === 'connected') {
            pushToast(`Connected to FastAPI backend (${health.latencyMs}ms).`, 'primary');
            addAudit('Verified FastAPI /health telemetry bridge', health.apiBaseUrl, 'SUCCESS');
          } else {
            pushToast(
              `Backend ${health.connectionState}; using labelled sample data.`,
              health.connectionState === 'unavailable' ? 'warning' : 'info'
            );
          }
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
    if (backendMetrics && dataOrigin === 'backend' && backendMetrics.timeRange === dashboardTimeRange) {
      return backendMetrics;
    }
    return computeDashboardMetrics(alerts, incidents, dashboardTimeRange, dataOrigin);
  }, [backendMetrics, alerts, incidents, dashboardTimeRange, dataOrigin]);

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
    const seq = 92811 + alerts.length;
    const newId = `EVT-${seq}-TG`;
    const nowTime = new Date().toISOString().slice(0, 19).replace('T', ' ');
    const scenario = customScenario ?? {
      title: 'Suspicious Container Escape Probe',
      tag: 'CVE-2024-21626',
      host: 'k8s-ingress-prod-02',
      hostKey: 'k8s-ingress',
      sourceTool: 'Falco Kernel',
      sourceKey: 'edr',
      severity: 'high' as const,
      description: 'Simulated container process procfs fd traversal targeting host namespace',
      mitreId: 'T1611',
    };

    const newAlert: AlertEvent = {
      id: newId,
      event_id: newId,
      severity: scenario.severity,
      timestamp: nowTime,
      relativeTime: 'Just now',
      streamSeq: `#${49103 + alerts.length}`,
      title: scenario.title,
      event_type: scenario.title,
      tag: scenario.tag,
      description: scenario.description,
      host: scenario.host,
      hostKey: scenario.hostKey,
      source_tool: scenario.sourceTool,
      sourceTool: scenario.sourceTool,
      sourceKey: scenario.sourceKey,
      sourceDetail: `${scenario.sourceTool} · sim_ingest`,
      raw_reference: `ref:sim_${seq}`,
      anomalyScore: scenario.severity === 'critical' ? 95 : scenario.severity === 'high' ? 86 : 68,
      anomalyLabel: scenario.severity === 'critical' ? 'High Deviation' : 'Elevated',
      tabCategory: 'simulation',
      status: 'active',
      isSimulated: true,
      dataOrigin,
      attributes: {
        ref: `ref:sim_${seq}`,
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

    const ingestRes = await ingestEvent({
      event_id: newAlert.event_id,
      timestamp: newAlert.timestamp,
      host: newAlert.host,
      source_tool: newAlert.source_tool,
      event_type: newAlert.event_type,
      severity: newAlert.severity,
      description: newAlert.description,
      raw_reference: newAlert.raw_reference,
    });

    setAlerts((prev) => [
      { ...newAlert, dataOrigin: ingestRes.dataOrigin },
      ...prev,
    ]);
    addAudit(`Ingested simulated telemetry event ${newId}`, scenario.host, 'FLAGGED');
    pushToast(
      ingestRes.dataOrigin === 'backend'
        ? `Posted ${newId} to POST /api/events/ingest.`
        : `Added simulated event ${newId} (Sample mode).`,
      'primary'
    );
  };

  const handleAlertQuickAction = (
    alertId: string,
    action: 'isolate' | 'revoke' | 'false_positive'
  ) => {
    const target = alerts.find((a) => a.event_id === alertId);
    if (!target) return;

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

  const handleCreateManualIncident = (payload: {
    shortTitle: string;
    primaryHost: string;
    severity: Severity;
    tactic: string;
  }) => {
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
      description: `Manual analyst triage case targeting ${payload.primaryHost} under ${payload.tactic}.`,
      timeLabel: 'Just now',
      primaryHost: payload.primaryHost,
      signalSummary: '1 manual signal / 1 host',
      assignee: 'SOC Analyst Tier 1',
      assigneeInitials: 'SA',
      assigneeType: 'sa',
      footerRight: 'Opened manually',
      openedAt: 'Opened just now (UTC)',
      blastRadiusLabel: `BLAST RADIUS: ${payload.severity.toUpperCase()}`,
      tactics: [payload.tactic],
      vectors: ['#CredentialAccess'],
      isSampleData: dataOrigin === 'sample',
      dataOrigin,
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
    addAudit(`Created manual incident ${newId}`, payload.primaryHost, 'QUEUED');
    pushToast(`Created incident dossier ${newId}.`, 'primary');
  };

  const handleUpdateIncidentStatus = (id: string, nextStatus: IncidentStatus) => {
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
        ? `Incident ${id} marked resolved.`
        : `Incident ${id} reopened for triage.`,
      'primary'
    );
  };

  const handleAnalyzeEvent = useCallback(
    async (eventId: string): Promise<ThreatAnalysis> => {
      const targetAlert = alerts.find((a) => a.event_id === eventId);
      const res = await analyzeEvent(eventId, targetAlert);
      return res.data;
    },
    [alerts]
  );

  const handleAiAnalystAction = (
    eventId: string,
    action: 'approve' | 'pcap' | 'escalate' | 'false_positive'
  ) => {
    const labelMap = {
      approve: `Approved AI hypothesis & locked case ${eventId}`,
      pcap: `Staged PCAP capture request for ${eventId}`,
      escalate: `Escalated ${eventId} to Tier 2 Lead`,
      false_positive: `Flagged ${eventId} as false positive`,
    };
    addAudit(labelMap[action], eventId, action === 'false_positive' ? 'FLAGGED' : 'SUCCESS');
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
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="lg:pl-64">
        <TopHeader
          activeSection={activeSection}
          systemStatus={systemStatus}
          dataOrigin={dataOrigin}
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
              dataOrigin={dataOrigin}
              isLoading={isLoading}
              apiError={apiError}
              initialSeverityFilter={alertSeverityFilter}
              initialSearchQuery={alertSearchQuery}
              autoRefresh={autoRefresh}
              onToggleAutoRefresh={() => setAutoRefresh((prev) => !prev)}
              onSimulateIngest={() => void handleSimulateIngest()}
              onInspectAlert={(alertId) => {
                setSelectedInvestigationId(alertId);
                setActiveSection('ai-investigation');
              }}
              onQuickAction={handleAlertQuickAction}
              onRetry={() => void synchronizeFromBackend(true)}
              onToast={pushToast}
            />
          )}

          {activeSection === 'incidents' && (
            <IncidentsView
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              systemStatus={systemStatus}
              dataOrigin={dataOrigin}
              isLoading={isLoading}
              apiError={apiError}
              onSelectIncident={setSelectedIncidentId}
              onCreateIncident={handleCreateManualIncident}
              onUpdateIncidentStatus={handleUpdateIncidentStatus}
              onDispatchPlaybook={(inc) => {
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
              onQueueIsolation={(inc) => {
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
              onRefreshIncidents={() => void synchronizeFromBackend(true)}
              onToast={pushToast}
            />
          )}

          {activeSection === 'ai-investigation' && (
            <AiInvestigationView
              selectedEventId={selectedInvestigationId}
              alerts={alerts}
              systemStatus={systemStatus}
              apiError={apiError}
              onSelectEventId={setSelectedInvestigationId}
              onAnalyzeEvent={handleAnalyzeEvent}
              onAnalystAction={handleAiAnalystAction}
              onRetry={() => void synchronizeFromBackend(true)}
            />
          )}

          {activeSection === 'simulation-lab' && (
            <SimulationLabView
              onInjectScenario={(scenario) => {
                void handleSimulateIngest(scenario);
              }}
            />
          )}

          {activeSection === 'response-queue' && (
            <ResponseQueueView
              queue={responseQueue}
              systemStatus={systemStatus}
              onApprove={(id) => {
                const executed = systemStatus.connectionState === 'connected';
                setResponseQueue((prev) =>
                  prev.map((q) =>
                    q.id === id ? { ...q, status: executed ? 'EXECUTED' : 'APPROVED DRY-RUN' } : q
                  )
                );
                addAudit(
                  executed
                    ? `Approved & dispatched SOAR item ${id}`
                    : `Recorded dry-run approval for ${id} (SOAR offline)`,
                  id,
                  executed ? 'SUCCESS' : 'QUEUED'
                );
                pushToast(
                  executed
                    ? `SOAR proposal ${id} approved and dispatched.`
                    : `Recorded analyst approval for ${id} (dry-run; backend SOAR unavailable).`,
                  executed ? 'primary' : 'info'
                );
              }}
              onReject={(id) => {
                setResponseQueue((prev) =>
                  prev.map((q) => (q.id === id ? { ...q, status: 'REJECTED' } : q))
                );
                addAudit(`Dismissed SOAR proposal ${id}`, id, 'FLAGGED');
                pushToast(`SOAR proposal ${id} dismissed.`, 'info');
              }}
            />
          )}

          {activeSection === 'log-management' && (
            <LogManagementView alerts={alerts} dataOrigin={dataOrigin} />
          )}
          {activeSection === 'performance' && (
            <PerformanceView
              systemStatus={systemStatus}
              onRefreshHealth={() => void synchronizeFromBackend(true)}
            />
          )}
          {activeSection === 'audit-trail' && (
            <AuditTrailView entries={auditLog} dataOrigin={dataOrigin} />
          )}

          {activeSection === 'settings' && (
            <SettingsView
              theme={theme}
              onToggleTheme={toggleTheme}
              autoRefresh={autoRefresh}
              onToggleAutoRefresh={() => setAutoRefresh((prev) => !prev)}
              systemStatus={systemStatus}
              apiBaseUrl={apiBaseUrl}
              onSaveApiBaseUrl={(url) => {
                setRuntimeApiBaseUrl(url);
                setApiBaseUrl(url.trim());
                void synchronizeFromBackend(true);
              }}
              onTestHealth={() => void synchronizeFromBackend(true)}
              onToast={pushToast}
            />
          )}
        </main>
      </div>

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
