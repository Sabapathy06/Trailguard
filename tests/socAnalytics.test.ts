import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { INITIAL_ALERTS, INITIAL_INCIDENTS } from '../src/data/mockSocData';
import {
  buildAlertsCsvContent,
  buildCapabilityMatrix,
  buildSystemEndpointStatuses,
  computeDashboardMetrics,
  computeRbacPermissions,
  computeRelativeTime,
  deduplicateAlerts,
  filterAlerts,
  filterAlertsByTimeRange,
  formatDatabaseLabel,
  formatDisplayTimestamp,
  pruneStaleInvestigationCache,
  sanitizeApiUrlForDisplay,
  sortAlerts,
} from '../src/utils/socAnalytics';
import { buildGlobalSearchResults } from '../src/components/TopHeader';
import {
  getOnboardingStorageKey,
  getSeverityGuide,
  ONBOARDING_STEPS,
  partitionResponseQueue,
  SEVERITY_GUIDES,
} from '../src/utils/uxHelpers';
import type { NavSection, ResponseQueueItem } from '../src/types/soc';
import {
  addIncidentNoteApi,
  analyzeEvent,
  approveSoarActionApi,
  bootstrapAdmin,
  checkHealth,
  clearAuthSession,
  COLD_START_API_TIMEOUT_MS,
  createIncidentApi,
  createSoarProposalApi,
  DEFAULT_API_TIMEOUT_MS,
  fetchAlerts,
  fetchAllAlerts,
  fetchAuditLogsApi,
  fetchAuthStatus,
  fetchIncidents,
  fetchMetrics,
  fetchSoarQueueApi,
  getApiBaseUrl,
  getAuthSession,
  ingestEvent,
  ingestLiveEventAndRefresh,
  loginUser,
  normalizeAlertFromApi,
  normalizeIncidentFromApi,
  normalizeMetricsFromApi,
  normalizeThreatAnalysisFromApi,
  setAuthSession,
  setRuntimeApiBaseUrl,
  subscribeToLiveEvents,
  trainMlModelApi,
  updateAlertStatusApi,
  updateIncidentApi,
  verifyAuthSession,
} from '../src/services/trailguardApi';

test('filterAlertsByTimeRange filters alerts by 1h, 24h, and 7d correctly', () => {
  const oneHour = filterAlertsByTimeRange(INITIAL_ALERTS, '1h');
  const twentyFourHours = filterAlertsByTimeRange(INITIAL_ALERTS, '24h');
  const sevenDays = filterAlertsByTimeRange(INITIAL_ALERTS, '7d');

  assert.ok(oneHour.length < twentyFourHours.length);
  assert.ok(twentyFourHours.length < sevenDays.length);
  assert.equal(sevenDays.length, INITIAL_ALERTS.length);
});

test('formatDisplayTimestamp and computeRelativeTime handle ISO UTC, null, and invalid dates safely', () => {
  assert.equal(formatDisplayTimestamp('2026-01-15T15:01:00Z'), '2026-01-15 15:01:00 UTC');
  assert.equal(formatDisplayTimestamp('not-a-date'), 'Invalid timestamp');
  assert.equal(formatDisplayTimestamp(null), 'Unknown timestamp');
  assert.equal(computeRelativeTime('not-a-date'), 'Unknown');

  const now = Date.parse('2026-01-15T15:05:00Z');
  assert.equal(computeRelativeTime('2026-01-15T15:01:00Z', now), '4m ago');
  assert.equal(computeRelativeTime('2026-01-15T15:04:45Z', now), 'Just now');
});

test('computeDashboardMetrics computes severity counts, snake_case fields, and incident counts dynamically', () => {
  const metrics7d = computeDashboardMetrics(INITIAL_ALERTS, INITIAL_INCIDENTS, '7d', 'sample');
  assert.equal(metrics7d.totalAlerts, INITIAL_ALERTS.length);
  assert.equal(metrics7d.total_events, INITIAL_ALERTS.length);
  assert.equal(metrics7d.total_alerts, INITIAL_ALERTS.length);
  assert.equal(metrics7d.critical_alerts, 2);
  assert.equal(metrics7d.high_alerts, 2);
  assert.equal(metrics7d.medium_alerts, 2);
  assert.equal(metrics7d.low_alerts, 3);
  assert.equal(metrics7d.severityCounts.critical, 2);
  assert.equal(metrics7d.severityCounts.high, 2);
  assert.equal(metrics7d.severityCounts.medium, 2);
  assert.equal(metrics7d.severityCounts.low, 3);
  assert.equal(metrics7d.activeIncidents, 3);
  assert.equal(metrics7d.resolvedIncidents, 1);
  assert.equal(metrics7d.donutSegments.length, 4);
  assert.equal(metrics7d.timelineSeries.length, 6);

  const emptyMetrics = computeDashboardMetrics([], [], '24h', 'sample');
  assert.equal(emptyMetrics.totalAlerts, 0);
  assert.equal(emptyMetrics.total_alerts, 0);
  assert.equal(emptyMetrics.critical_alerts, 0);
  assert.equal(emptyMetrics.activeIncidents, 0);
  assert.equal(emptyMetrics.suppressionRatePct, '0.0');
});

test('INITIAL_INCIDENTS satisfy backend Incident schema with incident_id, timestamp, and description', () => {
  for (const inc of INITIAL_INCIDENTS) {
    assert.ok(inc.incident_id.startsWith('INC-'));
    assert.ok(inc.timestamp.length > 0);
    assert.ok(inc.description.length > 10);
  }
});

test('sortAlerts sorts cleanly by severity, anomalyScore, and host', () => {
  const bySeverityDesc = sortAlerts(INITIAL_ALERTS, 'severity', 'desc');
  assert.equal(bySeverityDesc[0].severity, 'critical');
  assert.equal(bySeverityDesc[bySeverityDesc.length - 1].severity, 'low');

  const byScoreAsc = sortAlerts(INITIAL_ALERTS, 'anomalyScore', 'asc');
  assert.ok(byScoreAsc[0].anomalyScore <= byScoreAsc[byScoreAsc.length - 1].anomalyScore);

  const byHostAsc = sortAlerts(INITIAL_ALERTS, 'host', 'asc');
  assert.ok(byHostAsc[0].host.localeCompare(byHostAsc[1].host) <= 0);
});

test('filterAlerts matches raw_reference, event_id, and severity', () => {
  const byRawRef = filterAlerts(INITIAL_ALERTS, { query: 'syslog_auth_log_4091' });
  assert.equal(byRawRef.length, 1);
  assert.equal(byRawRef[0].event_id, 'EVT-92810-TG');

  const criticalOnly = filterAlerts(INITIAL_ALERTS, { severity: 'critical' });
  assert.ok(criticalOnly.every((alert) => alert.severity === 'critical'));
});

test('API normalizers hydrate Pavan FastAPI JSON payloads (created_at, alert_id, active_incidents, null/unexpected values) safely', () => {
  const backendAlert = normalizeAlertFromApi({
    alert_id: 'SAMPLE-ALT-001',
    event_id: 'SAMPLE-EVT-001',
    title: 'Synthetic authentication anomaly',
    severity: 'HIGH' as unknown as 'high',
    description: 'SYNTHETIC SAMPLE ONLY — generated locally for dashboard preview; not a real alert.',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:01:00Z',
    isSimulated: true,
  });
  assert.equal(backendAlert.id, 'SAMPLE-ALT-001');
  assert.equal(backendAlert.event_id, 'SAMPLE-EVT-001');
  assert.equal(backendAlert.severity, 'high');
  assert.equal(backendAlert.status, 'active');
  assert.equal(backendAlert.timestamp, '2026-01-15 15:01:00 UTC');
  assert.equal(backendAlert.isSimulated, true);
  assert.equal(backendAlert.tabCategory, 'review');
  assert.equal(backendAlert.hasAnomalyScore, false);
  assert.equal(backendAlert.anomalyScore, 0);
  assert.equal(backendAlert.dataOrigin, 'backend');

  const malformedAlert = normalizeAlertFromApi({
    event_id: 'EVT-EDGE-1',
    severity: 'urgent' as unknown as 'medium',
    created_at: 'invalid-ts',
    host: null as unknown as string,
  });
  assert.equal(malformedAlert.severity, 'medium');
  assert.equal(malformedAlert.timestamp, 'Invalid timestamp');
  assert.equal(malformedAlert.host, 'Unattributed host');

  const backendIncident = normalizeIncidentFromApi({
    incident_id: 'TEST-INC-001',
    title: 'Test incident',
    description: 'Correlated backend incident.',
    severity: 'medium',
    status: 'investigating',
    created_at: '2026-01-15T15:02:00Z',
    updated_at: '2026-01-15T15:02:00Z',
  });
  assert.equal(backendIncident.incident_id, 'TEST-INC-001');
  assert.equal(backendIncident.timestamp, '2026-01-15 15:02:00 UTC');
  assert.equal(backendIncident.statusLabel, 'UNDER INVESTIGATION');
  assert.equal(backendIncident.dataOrigin, 'backend');

  const zeroMetrics = normalizeMetricsFromApi(
    {
      total_events: 0,
      total_alerts: 0,
      critical_alerts: 0,
      high_alerts: 0,
      medium_alerts: 0,
      low_alerts: 0,
      active_incidents: 0,
      resolved_incidents: 0,
      total_incidents: 0,
    },
    INITIAL_ALERTS,
    INITIAL_INCIDENTS,
    '7d'
  );
  assert.equal(zeroMetrics.total_events, 0);
  assert.equal(zeroMetrics.total_alerts, 0);
  assert.equal(zeroMetrics.activeIncidents, 0);
  assert.equal(zeroMetrics.resolvedIncidents, 0);
  assert.equal(zeroMetrics.total_incidents, 0);
  assert.equal(zeroMetrics.dataOrigin, 'backend');
});

test('trailguardApi integrates end-to-end against FastAPI contract server including duplicates and validation errors', async () => {
  const alertsStore = [
    {
      alert_id: 'TEST-ALT-001',
      event_id: 'TEST-EVT-001',
      title: 'Suspicious SSH Brute Force',
      severity: 'high',
      description: 'Multiple failed SSH login attempts recorded by Wazuh.',
      status: 'open',
      created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      isSimulated: false,
    },
    // Duplicate event_id to verify client-side deduplication
    {
      alert_id: 'TEST-ALT-001-DUP',
      event_id: 'TEST-EVT-001',
      title: 'Duplicate alert',
      severity: 'high',
      description: 'Duplicate entry',
      status: 'open',
      created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      isSimulated: false,
    },
  ];

  const server = http.createServer((req, res) => {
    const url = req.url || '/';
    if (req.method === 'GET' && url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', database: 'connected' }));
      return;
    }
    if (req.method === 'GET' && url === '/api/alerts') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(alertsStore));
      return;
    }
    if (req.method === 'GET' && url === '/api/incidents') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify([]));
      return;
    }
    if (req.method === 'GET' && url.startsWith('/api/metrics')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          total_events: 1,
          total_alerts: 1,
          critical_alerts: 0,
          high_alerts: 1,
          medium_alerts: 0,
          low_alerts: 0,
          active_incidents: 0,
          resolved_incidents: 0,
          total_incidents: 0,
        })
      );
      return;
    }
    if (req.method === 'POST' && url === '/api/events/ingest') {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const parsed = JSON.parse(body) as { event_id?: string };
        if (parsed.event_id === 'TEST-EVT-001') {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'error',
              error: {
                code: 'duplicate_event',
                message: 'An event with this event_id already exists.',
              },
            })
          );
          return;
        }
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(parsed));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${address.port}`);

  try {
    const health = await checkHealth();
    assert.equal(health.connectionState, 'connected');
    assert.equal(health.database, 'connected');
    assert.equal(health.dataOrigin, 'backend');

    const alertsRes = await fetchAlerts();
    assert.equal(alertsRes.dataOrigin, 'backend');
    assert.equal(alertsRes.data.length, 1); // deduplicated!
    assert.equal(alertsRes.data[0].event_id, 'TEST-EVT-001');

    const incidentsRes = await fetchIncidents();
    assert.equal(incidentsRes.dataOrigin, 'backend');
    assert.equal(incidentsRes.data.length, 0);

    const metricsRes = await fetchMetrics(alertsRes.data, incidentsRes.data, '7d');
    assert.equal(metricsRes.dataOrigin, 'backend');
    assert.equal(metricsRes.data.total_events, 1);
    assert.equal(metricsRes.data.high_alerts, 1);
    assert.equal(metricsRes.data.activeIncidents, 0);

    const dupIngest = await ingestEvent({
      event_id: 'TEST-EVT-001',
      timestamp: '2026-01-15T10:00:00Z',
      host: 'test-host-01',
      source_tool: 'Wazuh',
      event_type: 'Test',
      severity: 'high',
      description: 'Duplicate test',
      raw_reference: 'test:dup',
    });
    assert.equal(dupIngest.dataOrigin, 'none');
    assert.ok(dupIngest.error?.includes('duplicate_event'));
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('trailguardApi returns no records when unconfigured or unavailable', async () => {
  setRuntimeApiBaseUrl('');
  const healthUnconfigured = await checkHealth();
  assert.equal(healthUnconfigured.connectionState, 'disconnected');
  assert.equal(healthUnconfigured.connection_status, 'disconnected');
  assert.equal(healthUnconfigured.service_name, 'TrailGuard FastAPI Backend');
  assert.ok(healthUnconfigured.last_updated.length > 0);
  assert.equal(healthUnconfigured.dataOrigin, 'none');

  const alertsRes = await fetchAlerts();
  assert.equal(alertsRes.dataOrigin, 'none');
  assert.equal(alertsRes.connectionState, 'disconnected');
  assert.equal(alertsRes.data.length, 0);

  const metricsRes = await fetchMetrics([], [], '7d');
  assert.equal(metricsRes.dataOrigin, 'none');
  assert.equal(metricsRes.connectionState, 'disconnected');
  assert.equal(metricsRes.data.total_alerts, 0);

  setRuntimeApiBaseUrl('http://127.0.0.1:59999');
  const healthUnavailable = await checkHealth();
  assert.equal(healthUnavailable.connectionState, 'disconnected');
  assert.equal(healthUnavailable.connection_status, 'disconnected');
  assert.equal(healthUnavailable.dataOrigin, 'none');

  const unreachableAlerts = await fetchAlerts();
  assert.equal(unreachableAlerts.connectionState, 'disconnected');
  assert.equal(unreachableAlerts.dataOrigin, 'none');
  assert.equal(unreachableAlerts.data.length, 0);

  setRuntimeApiBaseUrl('');
  const analysis = await analyzeEvent('EVT-92807-TG');
  assert.equal(analysis.dataOrigin, 'none');
  assert.equal(analysis.connectionState, 'disconnected');
  assert.equal(analysis.data.isAiGenerated, false);
  assert.equal(analysis.data.analysisState, 'error');
  assert.equal(analysis.data.eventId, 'EVT-92807-TG');
});

test('TopHeader global search maps alert results to event_id for both backend and sample alerts', () => {
  const backendAlert = normalizeAlertFromApi({
    alert_id: 'SAMPLE-ALT-001',
    event_id: 'SAMPLE-EVT-001',
    title: 'Synthetic authentication anomaly',
    severity: 'high',
    description: 'SYNTHETIC SAMPLE ONLY',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:01:00Z',
    isSimulated: true,
  });

  // Backend alert has alert_id !== event_id (id === 'SAMPLE-ALT-001', event_id === 'SAMPLE-EVT-001')
  assert.equal(backendAlert.id, 'SAMPLE-ALT-001');
  assert.equal(backendAlert.event_id, 'SAMPLE-EVT-001');

  // Searching by event_id or alert_id must return id: event_id for onInspectAlert
  const byEventId = buildGlobalSearchResults('SAMPLE-EVT-001', [backendAlert], []);
  assert.equal(byEventId.alerts.length, 1);
  assert.equal(byEventId.alerts[0].kind, 'alert');
  if (byEventId.alerts[0].kind === 'alert') {
    assert.equal(byEventId.alerts[0].id, 'SAMPLE-EVT-001');
  }

  const byAlertId = buildGlobalSearchResults('SAMPLE-ALT-001', [backendAlert], []);
  assert.equal(byAlertId.alerts.length, 1);
  assert.equal(byAlertId.alerts[0].kind, 'alert');
  if (byAlertId.alerts[0].kind === 'alert') {
    assert.equal(byAlertId.alerts[0].id, 'SAMPLE-EVT-001');
  }

  // Sample alert continues to map to its event_id
  const sampleSearch = buildGlobalSearchResults('EVT-92810-TG', INITIAL_ALERTS, INITIAL_INCIDENTS);
  assert.equal(sampleSearch.alerts.length, 1);
  assert.equal(sampleSearch.alerts[0].kind, 'alert');
  if (sampleSearch.alerts[0].kind === 'alert') {
    assert.equal(sampleSearch.alerts[0].id, 'EVT-92810-TG');
  }
});

test('ingestLiveEventAndRefresh refreshes alerts and metrics on HTTP 201 without fabricating alerts, and handles failures gracefully', async () => {
  let eventsCount = 1;
  let generateAlertOnIngest = false;
  let refreshMode: 'ok' | 'alerts_500' | 'metrics_500' | 'ingest_200_wrong_status' = 'ok';
  let refreshCalls = { alerts: 0, metrics: 0 };

  const storedAlerts: Array<Record<string, unknown>> = [
    {
      alert_id: 'SAMPLE-ALT-001',
      event_id: 'SAMPLE-EVT-001',
      title: 'Existing Backend Alert',
      severity: 'high',
      description: 'SYNTHETIC SAMPLE ONLY — existing alert.',
      status: 'open',
      created_at: new Date().toISOString(),
      isSimulated: true,
    },
  ];

  const server = http.createServer((req, res) => {
    if (req.url === '/api/events/ingest' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const parsed = JSON.parse(body);
        if (parsed.event_id === 'EVT-DUP-409') {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'error',
              error: { code: 'duplicate_event', message: 'Duplicate event_id' },
            })
          );
          return;
        }
        if (refreshMode === 'ingest_200_wrong_status') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(parsed));
          return;
        }
        eventsCount += 1;
        if (generateAlertOnIngest) {
          storedAlerts.unshift({
            alert_id: `ALT-${eventsCount}`,
            event_id: parsed.event_id,
            title: parsed.event_type,
            severity: parsed.severity,
            description: parsed.description,
            status: 'open',
            created_at: parsed.timestamp,
            isSimulated: true,
          });
        }
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(parsed));
      });
      return;
    }

    if (req.url === '/api/alerts') {
      refreshCalls.alerts += 1;
      if (refreshMode === 'alerts_500') {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'error',
            error: { code: 'alerts_unavailable', message: 'Alerts query failed' },
          })
        );
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(storedAlerts));
      return;
    }

    if (req.url?.startsWith('/api/metrics')) {
      refreshCalls.metrics += 1;
      if (refreshMode === 'metrics_500') {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'error',
            error: { code: 'metrics_unavailable', message: 'Metrics query failed' },
          })
        );
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          total_events: eventsCount,
          total_alerts: storedAlerts.length,
          critical_alerts: storedAlerts.filter((a) => a.severity === 'critical').length,
          high_alerts: storedAlerts.filter((a) => a.severity === 'high').length,
          medium_alerts: storedAlerts.filter((a) => a.severity === 'medium').length,
          low_alerts: storedAlerts.filter((a) => a.severity === 'low').length,
          active_incidents: 0,
          resolved_incidents: 0,
          total_incidents: 0,
        })
      );
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);

  try {
    // 1. Successful HTTP 201 where backend stores security_event only (does NOT generate alert)
    const okNoAlert = await ingestLiveEventAndRefresh(
      {
        event_id: 'EVT-LIVE-201',
        timestamp: '2026-01-15T15:10:00Z',
        host: 'k8s-ingress-prod-02',
        source_tool: 'Sysmon',
        event_type: 'Container Escape Probe',
        severity: 'high',
        description: 'SYNTHETIC SAMPLE ONLY — test event.',
        raw_reference: 'sample:sim_1',
      },
      { currentIncidents: [], timeRange: '7d' }
    );
    assert.equal(okNoAlert.ingested, true);
    assert.equal(okNoAlert.statusCode, 201);
    assert.equal(okNoAlert.alertGeneratedByBackend, false);
    assert.equal(okNoAlert.refreshError, undefined);
    assert.equal(refreshCalls.alerts, 1);
    assert.equal(refreshCalls.metrics, 1);
    assert.equal(okNoAlert.alertsResult?.data.length, 1); // No fabricated local alert!
    assert.equal(okNoAlert.metricsResult?.data.total_events, 2);

    // 2. Successful HTTP 201 when backend DOES generate an alert
    generateAlertOnIngest = true;
    const okWithAlert = await ingestLiveEventAndRefresh(
      {
        event_id: 'EVT-LIVE-202',
        timestamp: '2026-01-15T15:11:00Z',
        host: 'k8s-ingress-prod-02',
        source_tool: 'Sysmon',
        event_type: 'Generated Alert Event',
        severity: 'critical',
        description: 'SYNTHETIC SAMPLE ONLY — alert generated.',
        raw_reference: 'sample:sim_2',
      },
      { currentIncidents: [], timeRange: '7d' }
    );
    assert.equal(okWithAlert.ingested, true);
    assert.equal(okWithAlert.alertGeneratedByBackend, true);
    assert.equal(okWithAlert.alertsResult?.data.length, 2);
    assert.equal(okWithAlert.alertsResult?.data[0].event_id, 'EVT-LIVE-202');
    assert.equal(okWithAlert.metricsResult?.data.total_events, 3);
    assert.equal(okWithAlert.metricsResult?.data.critical_alerts, 1);

    // 3. Failed ingestion (409 duplicate) does NOT call refresh endpoints
    const prevAlertsCalls = refreshCalls.alerts;
    const prevMetricsCalls = refreshCalls.metrics;
    const dupFail = await ingestLiveEventAndRefresh(
      {
        event_id: 'EVT-DUP-409',
        timestamp: '2026-01-15T15:12:00Z',
        host: 'k8s-ingress-prod-02',
        source_tool: 'Sysmon',
        event_type: 'Dup Event',
        severity: 'high',
        description: 'Duplicate test',
        raw_reference: 'sample:dup',
      },
      { currentIncidents: [], timeRange: '7d' }
    );
    assert.equal(dupFail.ingested, false);
    assert.equal(dupFail.statusCode, 409);
    assert.ok(dupFail.error?.includes('duplicate_event'));
    assert.equal(refreshCalls.alerts, prevAlertsCalls);
    assert.equal(refreshCalls.metrics, prevMetricsCalls);

    // 4. Non-201 HTTP 200 status is rejected cleanly
    refreshMode = 'ingest_200_wrong_status';
    const wrongStatus = await ingestLiveEventAndRefresh(
      {
        event_id: 'EVT-200-BAD',
        timestamp: '2026-01-15T15:13:00Z',
        host: 'host-a',
        source_tool: 'Wazuh',
        event_type: 'Wrong status test',
        severity: 'medium',
        description: 'Non-201 test',
        raw_reference: 'sample:200',
      },
      { currentIncidents: [], timeRange: '7d' }
    );
    assert.equal(wrongStatus.ingested, false);
    assert.equal(wrongStatus.statusCode, 200);
    assert.ok(wrongStatus.error?.includes('Expected HTTP 201'));

    // 5. Refresh error after HTTP 201 (/api/alerts 500 & /api/metrics 500) handled gracefully
    refreshMode = 'alerts_500';
    const alertRefreshErr = await ingestLiveEventAndRefresh(
      {
        event_id: 'EVT-REF-ALERTS-500',
        timestamp: '2026-01-15T15:14:00Z',
        host: 'host-a',
        source_tool: 'Wazuh',
        event_type: 'Refresh alerts failure',
        severity: 'high',
        description: 'SYNTHETIC SAMPLE ONLY',
        raw_reference: 'sample:err1',
      },
      { currentIncidents: [], timeRange: '7d' }
    );
    assert.equal(alertRefreshErr.ingested, true);
    assert.ok(alertRefreshErr.refreshError?.includes('alerts_unavailable'));
    assert.equal(alertRefreshErr.alertsResult?.dataOrigin, 'none');
    assert.equal(alertRefreshErr.metricsResult?.dataOrigin, 'backend');

    refreshMode = 'metrics_500';
    const metricsRefreshErr = await ingestLiveEventAndRefresh(
      {
        event_id: 'EVT-REF-METRICS-500',
        timestamp: '2026-01-15T15:15:00Z',
        host: 'host-a',
        source_tool: 'Wazuh',
        event_type: 'Refresh metrics failure',
        severity: 'high',
        description: 'SYNTHETIC SAMPLE ONLY',
        raw_reference: 'sample:err2',
      },
      { currentIncidents: [], timeRange: '7d' }
    );
    assert.equal(metricsRefreshErr.ingested, true);
    assert.ok(metricsRefreshErr.refreshError?.includes('metrics_unavailable'));
    assert.equal(metricsRefreshErr.alertsResult?.dataOrigin, 'backend');
    assert.equal(metricsRefreshErr.metricsResult?.dataOrigin, 'none');

    // 6. Demo mode fallback remains functional when unconfigured
    setRuntimeApiBaseUrl('');
    const demoIngest = await ingestLiveEventAndRefresh(
      {
        event_id: 'EVT-DEMO-MODE',
        timestamp: '2026-01-15T15:16:00Z',
        host: 'demo-host',
        source_tool: 'Wazuh',
        event_type: 'Demo Test',
        severity: 'medium',
        description: 'Demo mode test',
        raw_reference: 'sample:demo',
      },
      { currentIncidents: INITIAL_INCIDENTS, timeRange: '7d' }
    );
    assert.equal(demoIngest.ingested, false);
    assert.ok(demoIngest.error?.includes('not configured'));
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('normalizeAlertFromApi preserves real backend fields without fabricating unavailable host, source_tool, or raw_reference', () => {
  const minimalBackendAlert = normalizeAlertFromApi({
    alert_id: 'WAZUH-ALERT-1774600000.123',
    event_id: 'WAZUH-1774600000.123',
    title: 'SYNTHETIC FIXTURE: repeated authentication failures',
    severity: 'high',
    description: 'SYNTHETIC FIXTURE: repeated authentication failures',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:00:00Z',
    isSimulated: false,
  });

  assert.equal(minimalBackendAlert.alert_id, 'WAZUH-ALERT-1774600000.123');
  assert.equal(minimalBackendAlert.event_id, 'WAZUH-1774600000.123');
  assert.equal(minimalBackendAlert.apiStatus, 'open');
  assert.equal(minimalBackendAlert.hasHost, false);
  assert.equal(minimalBackendAlert.hasSourceTool, false);
  assert.equal(minimalBackendAlert.hasRawReference, false);
  assert.equal(minimalBackendAlert.source_tool, 'Unavailable');
  assert.equal(minimalBackendAlert.raw_reference, 'Unavailable');
  assert.equal(minimalBackendAlert.attributes.ref, 'Not provided by /api/alerts');
  assert.equal(minimalBackendAlert.attributes.sha256, 'Not provided by /api/alerts');

  // Search filter should match by alert_id as well as event_id
  assert.equal(
    filterAlerts([minimalBackendAlert], { query: 'WAZUH-ALERT-1774600000.123' }).length,
    1
  );

  // When backend joins security_events fields, they are mapped directly
  const enrichedBackendAlert = normalizeAlertFromApi({
    alert_id: 'WAZUH-ALERT-2',
    event_id: 'WAZUH-2',
    title: 'Brute Force',
    event_type: 'Authentication Failed',
    severity: 'high',
    host: 'fixture-endpoint-01',
    source_tool: 'Wazuh',
    raw_reference: 'wazuh:alert:2',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:00:00Z',
    isSimulated: false,
  });
  assert.equal(enrichedBackendAlert.hasHost, true);
  assert.equal(enrichedBackendAlert.hasSourceTool, true);
  assert.equal(enrichedBackendAlert.hasRawReference, true);
  assert.equal(enrichedBackendAlert.host, 'fixture-endpoint-01');
  assert.equal(enrichedBackendAlert.source_tool, 'Wazuh');
  assert.equal(enrichedBackendAlert.raw_reference, 'wazuh:alert:2');
  assert.equal(enrichedBackendAlert.event_type, 'Authentication Failed');
});

test('fetchAlerts handles X-Total-Count, empty [], HTTP 500 error, and retry recovery cleanly', async () => {
  let mode: 'error' | 'empty' | 'success' = 'error';

  const server = http.createServer((req, res) => {
    if (req.url?.startsWith('/api/alerts')) {
      if (mode === 'error') {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'error',
            error: { code: 'db_error', message: 'SQLite query failed' },
          })
        );
        return;
      }
      if (mode === 'empty') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'X-Total-Count': '0',
          'X-Limit': '50',
          'X-Offset': '0',
        });
        res.end(JSON.stringify([]));
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'X-Total-Count': '12',
        'X-Limit': '50',
        'X-Offset': '0',
      });
      res.end(
        JSON.stringify([
          {
            alert_id: 'ALT-100',
            event_id: 'EVT-100',
            title: 'Real Backend Alert',
            severity: 'critical',
            description: 'Stored in SQLite',
            status: 'open',
            created_at: '2026-01-15T15:01:00Z',
            isSimulated: false,
          },
        ])
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);

  try {
    const errRes = await fetchAlerts();
    assert.equal(errRes.dataOrigin, 'none');
    assert.equal(errRes.statusCode, 500);
    assert.ok(errRes.error?.includes('db_error'));

    mode = 'empty';
    const emptyRes = await fetchAlerts();
    assert.equal(emptyRes.dataOrigin, 'backend');
    assert.equal(emptyRes.data.length, 0);
    assert.equal(emptyRes.totalCount, 0);
    assert.equal(emptyRes.error, undefined);

    mode = 'success';
    const okRes = await fetchAlerts();
    assert.equal(okRes.dataOrigin, 'backend');
    assert.equal(okRes.data.length, 1);
    assert.equal(okRes.totalCount, 12);
    assert.equal(okRes.data[0].alert_id, 'ALT-100');
    assert.equal(okRes.data[0].apiStatus, 'open');
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Day 4 normalizeAlertFromApi and analyzeEvent handle ML/AI fields, omitted scores, 404/503 unavailable states, and 500 errors without fabrication', async () => {
  const enrichedAlert = normalizeAlertFromApi({
    alert_id: 'ALT-ML-1',
    event_id: 'EVT-ML-1',
    title: 'Suspicious Sudo Execution',
    event_type: 'Privilege Escalation',
    severity: 'high',
    host: 'app-node-01',
    source_tool: 'Wazuh',
    raw_reference: 'wazuh:9001',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:05:00Z',
    anomaly_score: 0.91,
    model_version: 'iforest-v1.2',
    investigation_status: 'completed',
    ai_explanation: 'Sudo executed with unusual parent process chain.',
    recommended_actions: ['Review sudoers policy', 'Inspect parent process PID 4412'],
  });
  assert.equal(enrichedAlert.hasAnomalyScore, true);
  assert.equal(enrichedAlert.anomalyScore, 91);
  assert.equal(enrichedAlert.modelVersion, 'iforest-v1.2');
  assert.equal(enrichedAlert.investigationStatus, 'completed');
  assert.equal(enrichedAlert.aiExplanation, 'Sudo executed with unusual parent process chain.');
  assert.deepEqual(enrichedAlert.recommendedSteps, [
    'Review sudoers policy',
    'Inspect parent process PID 4412',
  ]);

  const unanalyzedAlert = normalizeAlertFromApi({
    alert_id: 'ALT-NO-ML',
    event_id: 'EVT-NO-ML',
    title: 'Rule-based Alert',
    severity: 'critical',
    description: 'Static rule match without ML scoring',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:06:00Z',
  });
  assert.equal(unanalyzedAlert.hasAnomalyScore, false);
  assert.equal(unanalyzedAlert.modelVersion, null);
  assert.equal(unanalyzedAlert.aiExplanation, null);
  assert.equal(unanalyzedAlert.recommendedSteps, null);

  let mode: 'full' | 'no_ml_score' | 'missing_creds_503' | 'unimplemented_404' | 'server_error_500' =
    'full';

  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url?.includes('/analyze')) {
      if (mode === 'full') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            event_id: 'EVT-NO-ML',
            alert_id: 'ALT-NO-ML',
            timestamp: '2026-01-15T15:06:00Z',
            host: 'prod-auth-01',
            source_tool: 'Wazuh',
            event_type: 'Privilege Escalation Attempt',
            description: 'Static rule match without ML scoring',
            raw_reference: 'ref:auditd_101',
            severity: 'high',
            anomaly_score: 88,
            model_version: 'iforest-v2.0',
            investigation_status: 'completed',
            ai_explanation: 'Correlated sudoedit buffer spike after SSH key login.',
            recommended_next_steps: [
              'Verify authorized_keys for deploy-worker',
              'Collect auditd logs for host prod-auth-01',
            ],
            is_ai_generated: true,
          })
        );
        return;
      }
      if (mode === 'no_ml_score') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            event_id: 'EVT-NO-ML',
            severity: 'critical',
            investigation_status: 'completed',
            ai_explanation: 'Rule-based explanation without ML anomaly score.',
          })
        );
        return;
      }
      if (mode === 'missing_creds_503') {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'error',
            error: {
              code: 'missing_ai_credentials',
              message: 'Backend AI API key is not configured.',
            },
          })
        );
        return;
      }
      if (mode === 'unimplemented_404') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ detail: 'Not Found' }));
        return;
      }
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'error',
          error: { code: 'analysis_error', message: 'ML inference service crashed.' },
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);

  try {
    // 1. Full ML + AI backend response
    const fullRes = await analyzeEvent('EVT-NO-ML', unanalyzedAlert, { backendConnected: true });
    assert.equal(fullRes.dataOrigin, 'backend');
    assert.equal(fullRes.data.analysisState, 'completed');
    assert.equal(fullRes.data.hasAnomalyScore, true);
    assert.equal(fullRes.data.anomalyScore, 88);
    assert.equal(fullRes.data.modelVersion, 'iforest-v2.0');
    assert.equal(fullRes.data.investigationStatus, 'completed');
    assert.equal(fullRes.data.isAiGenerated, true);
    assert.equal(
      fullRes.data.narrativeParagraphs[0],
      'Correlated sudoedit buffer spike after SSH key login.'
    );
    assert.equal(fullRes.data.recommendedSteps?.length, 2);
    assert.equal(fullRes.data.blastRadiusNodes, null);

    // 2. Backend omits anomaly_score -> frontend must NOT invent one
    mode = 'no_ml_score';
    const noScoreRes = await analyzeEvent('EVT-NO-ML', unanalyzedAlert, {
      backendConnected: true,
    });
    assert.equal(noScoreRes.data.hasAnomalyScore, false);
    assert.equal(noScoreRes.data.anomalyScore, null);
    assert.equal(noScoreRes.data.severity, 'critical');

    // 3. Missing AI credentials (503) -> unavailable state, no fake AI narrative or score
    mode = 'missing_creds_503';
    const credsRes = await analyzeEvent('EVT-NO-ML', unanalyzedAlert, {
      backendConnected: true,
    });
    assert.equal(credsRes.dataOrigin, 'backend');
    assert.equal(credsRes.data.analysisState, 'unavailable');
    assert.equal(credsRes.data.hasAnomalyScore, false);
    assert.equal(credsRes.data.anomalyScore, null);
    assert.equal(credsRes.data.narrativeParagraphs.length, 0);
    assert.ok(credsRes.data.errorMessage?.includes('missing_ai_credentials'));

    // 4. Unimplemented endpoint (404) -> unavailable state (never falls back to sample mock!)
    mode = 'unimplemented_404';
    const notImplRes = await analyzeEvent('EVT-92810-TG', unanalyzedAlert, {
      backendConnected: true,
    });
    assert.equal(notImplRes.dataOrigin, 'backend');
    assert.equal(notImplRes.data.analysisState, 'unavailable');
    assert.equal(notImplRes.data.modelVersion, null);
    assert.equal(notImplRes.data.narrativeParagraphs.length, 0);

    // 5. Server 500 error -> explicit error state for Retry UI
    mode = 'server_error_500';
    const errRes = await analyzeEvent('EVT-NO-ML', unanalyzedAlert, { backendConnected: true });
    assert.equal(errRes.dataOrigin, 'backend');
    assert.equal(errRes.data.analysisState, 'error');
    assert.equal(errRes.data.statusCode, 500);
    assert.ok(errRes.data.errorMessage?.includes('analysis_error'));
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('buildAlertsCsvContent exports Unscored when hasAnomalyScore is false while preserving real scores and columns', () => {
  const unscoredBackend = normalizeAlertFromApi({
    alert_id: 'ALT-UNSCORED-1',
    event_id: 'EVT-UNSCORED-1',
    title: 'Firewall "Blocked" Scan',
    event_type: 'Firewall "Blocked" Scan',
    severity: 'medium',
    host: 'edge-gw-01',
    source_tool: 'Suricata',
    raw_reference: 'suricata:1001',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:10:00Z',
  });
  const scoredBackend = normalizeAlertFromApi({
    alert_id: 'ALT-SCORED-1',
    event_id: 'EVT-SCORED-1',
    title: 'ML High Deviation',
    event_type: 'ML High Deviation',
    severity: 'critical',
    host: 'app-node-02',
    source_tool: 'Wazuh',
    raw_reference: 'wazuh:2002',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:11:00Z',
    anomaly_score: 91,
  });
  const zeroScoredBackend = normalizeAlertFromApi({
    alert_id: 'ALT-ZERO-1',
    event_id: 'EVT-ZERO-1',
    title: 'Explicit Zero Score',
    event_type: 'Explicit Zero Score',
    severity: 'low',
    host: 'app-node-03',
    source_tool: 'Wazuh',
    raw_reference: 'wazuh:2003',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:12:00Z',
    anomaly_score: 0,
  });

  const csv = buildAlertsCsvContent([unscoredBackend, scoredBackend, zeroScoredBackend]);
  const lines = csv.split('\n');

  assert.equal(
    lines[0],
    'event_id,severity,timestamp,event_type,host,source_tool,raw_reference,anomaly_score,data_origin'
  );
  assert.equal(lines.length, 4);

  // Unscored alert must NOT export 0
  assert.equal(
    lines[1],
    'EVT-UNSCORED-1,MEDIUM,"2026-01-15 15:10:00 UTC","Firewall ""Blocked"" Scan",edge-gw-01,"Suricata","suricata:1001",Unscored,backend'
  );
  // Scored alert preserves actual numeric score 91
  assert.equal(
    lines[2],
    'EVT-SCORED-1,CRITICAL,"2026-01-15 15:11:00 UTC","ML High Deviation",app-node-02,"Wazuh","wazuh:2002",91,backend'
  );
  // Explicit 0 from ML model preserves 0
  assert.equal(
    lines[3],
    'EVT-ZERO-1,LOW,"2026-01-15 15:12:00 UTC","Explicit Zero Score",app-node-03,"Wazuh","wazuh:2003",0,backend'
  );
});

test('pruneStaleInvestigationCache evicts stale unavailable/error entries on backend alert reload while preserving completed dossiers', async () => {
  const unavailableAlert = normalizeAlertFromApi({
    alert_id: 'ALT-1',
    event_id: 'EVT-UNAVAIL-1',
    title: 'SSH Anomaly',
    severity: 'high',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:20:00Z',
  });
  const completedAlert = normalizeAlertFromApi({
    alert_id: 'ALT-2',
    event_id: 'EVT-DONE-2',
    title: 'Completed Alert',
    severity: 'medium',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:21:00Z',
  });

  const unavailableDossier = (
    await analyzeEvent('EVT-UNAVAIL-1', unavailableAlert, { backendConnected: false })
  ).data;
  // Simulate a cached backend 'unavailable' dossier (e.g. from earlier 503 missing_ai_credentials)
  const cachedUnavailable = {
    ...unavailableDossier,
    eventId: 'EVT-UNAVAIL-1',
    dataOrigin: 'backend' as const,
    analysisState: 'unavailable' as const,
    hasAnomalyScore: false,
    anomalyScore: null,
    narrativeParagraphs: [],
  };
  const cachedCompleted = {
    ...cachedUnavailable,
    eventId: 'EVT-DONE-2',
    analysisState: 'completed' as const,
    hasAnomalyScore: true,
    anomalyScore: 84,
    modelVersion: 'iforest-v2.0',
    narrativeParagraphs: ['Verified ML/AI dossier.'],
  };

  const cache = {
    'live:EVT-UNAVAIL-1': cachedUnavailable,
    'live:EVT-DONE-2': cachedCompleted,
  };
  const errors = {
    'live:EVT-UNAVAIL-1': '503 missing_ai_credentials',
  };

  // Disconnected state must NOT evict live entries
  const disconnectedRes = pruneStaleInvestigationCache(
    cache,
    errors,
    [unavailableAlert, completedAlert],
    false
  );
  assert.equal(disconnectedRes.cacheChanged, false);
  assert.equal(disconnectedRes.errorsChanged, false);

  // Successful backend alerts reload evicts unavailable entry & error, preserves completed dossier
  const reloadedRes = pruneStaleInvestigationCache(
    cache,
    errors,
    [unavailableAlert, completedAlert],
    true
  );
  assert.equal(reloadedRes.cacheChanged, true);
  assert.equal(reloadedRes.errorsChanged, true);
  assert.deepEqual(reloadedRes.evictedKeys, ['live:EVT-UNAVAIL-1']);
  assert.equal(reloadedRes.nextCache['live:EVT-UNAVAIL-1'], undefined);
  assert.equal(reloadedRes.nextCache['live:EVT-DONE-2'], cachedCompleted);
  assert.equal(reloadedRes.nextErrors['live:EVT-UNAVAIL-1'], undefined);

  // Subsequent reload when EVT-DONE-2 carries a newly updated ML score DOES invalidate stale score
  const rescoredAlert = normalizeAlertFromApi({
    alert_id: 'ALT-2',
    event_id: 'EVT-DONE-2',
    title: 'Completed Alert',
    severity: 'high',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:21:00Z',
    anomaly_score: 95,
    model_version: 'iforest-v2.1',
  });
  const rescoredRes = pruneStaleInvestigationCache(
    reloadedRes.nextCache,
    reloadedRes.nextErrors,
    [unavailableAlert, rescoredAlert],
    true
  );
  assert.equal(rescoredRes.cacheChanged, true);
  assert.deepEqual(rescoredRes.evictedKeys, ['live:EVT-DONE-2']);
});

test('Day 5 normalizeIncidentFromApi avoids fabricating missing fields and sorts timeline + preserves notes honestly', () => {
  const minimalBackendIncident = normalizeIncidentFromApi({
    incident_id: 'INC-PAVAN-001',
    title: 'Repeated SSH failures',
    description: 'Correlated failed login burst',
    severity: 'high',
    status: 'open',
    created_at: '2026-01-15T15:00:00Z',
    updated_at: '2026-01-15T15:10:00Z',
  });

  assert.equal(minimalBackendIncident.hasPrimaryHost, false);
  assert.equal(minimalBackendIncident.primaryHost, 'Unavailable');
  assert.equal(minimalBackendIncident.hasAssignee, false);
  assert.equal(minimalBackendIncident.assignee, 'Unavailable');
  assert.equal(minimalBackendIncident.tactics.length, 0);
  assert.equal(minimalBackendIncident.hasTimeline, false);
  assert.equal(minimalBackendIncident.timeline.length, 0);
  assert.equal(minimalBackendIncident.notesSupported, false);
  assert.equal(minimalBackendIncident.hasNotes, false);
  assert.equal(minimalBackendIncident.hasInvestigationStatus, false);
  assert.equal(minimalBackendIncident.investigationStatus, null);
  assert.equal(minimalBackendIncident.hasAnomalyScore, false);
  assert.equal(minimalBackendIncident.anomalyScore, null);
  assert.equal(minimalBackendIncident.hasRecommendation, false);
  assert.equal(minimalBackendIncident.linkedAlertId, null);

  const enrichedBackendIncident = normalizeIncidentFromApi({
    incident_id: 'INC-ENRICHED-002',
    title: 'Privilege Escalation Campaign',
    description: 'Correlated sudoedit and lateral probe',
    severity: 'critical',
    status: 'investigating',
    created_at: '2026-01-15T15:00:00Z',
    updated_at: '2026-01-15T15:25:00Z',
    host: 'prod-auth-01',
    assignee: 'M. Kova (SecOps)',
    investigation_status: 'in_progress',
    anomaly_score: 0.94,
    linked_event_id: 'EVT-ML-99',
    tactics: ['TA0004 Privilege Escalation'],
    recommendation: 'Verify sudoers integrity and revoke session.',
    timeline: [
      {
        timestamp: '2026-01-15T15:12:00Z',
        title: 'Lateral Probe',
        badge: 'Zeek',
        severity: 'high',
        description: 'Outbound SMB scan',
      },
      {
        timestamp: '2026-01-15T15:02:00Z',
        title: 'Initial SSH Login',
        badge: 'AuditD',
        severity: 'medium',
        description: 'SSH login observed',
      },
    ],
    notes: [
      {
        id: 'N-1',
        content: 'Confirmed unexpected sudo invocation by deploy user.',
        author: 'A. Patel',
        created_at: '2026-01-15T15:18:00Z',
      },
      {
        content: 'Plain note without author or timestamp.',
      },
    ],
  });

  assert.equal(enrichedBackendIncident.hasPrimaryHost, true);
  assert.equal(enrichedBackendIncident.primaryHost, 'prod-auth-01');
  assert.equal(enrichedBackendIncident.hasAssignee, true);
  assert.equal(enrichedBackendIncident.assignee, 'M. Kova (SecOps)');
  assert.equal(enrichedBackendIncident.assigneeInitials, 'MK');
  assert.equal(enrichedBackendIncident.investigationStatus, 'in_progress');
  assert.equal(enrichedBackendIncident.hasAnomalyScore, true);
  assert.equal(enrichedBackendIncident.anomalyScore, 94);
  assert.equal(enrichedBackendIncident.linkedAlertId, 'EVT-ML-99');
  assert.equal(enrichedBackendIncident.hasRecommendation, true);
  // Timeline must be sorted ascending chronologically!
  assert.equal(enrichedBackendIncident.timeline.length, 2);
  assert.equal(enrichedBackendIncident.timeline[0].title, 'Initial SSH Login');
  assert.equal(enrichedBackendIncident.timeline[1].title, 'Lateral Probe');
  // Notes preserve author/timestamp only when provided
  assert.equal(enrichedBackendIncident.notesSupported, true);
  assert.equal(enrichedBackendIncident.notes?.length, 2);
  assert.equal(enrichedBackendIncident.notes?.[0].author, 'A. Patel');
  assert.equal(enrichedBackendIncident.notes?.[0].timestamp, '2026-01-15 15:18:00 UTC');
  assert.equal(enrichedBackendIncident.notes?.[1].author, null);
  assert.equal(enrichedBackendIncident.notes?.[1].timestamp, null);
});

test('Day 5 fetchIncidents handles HTTP 500 cleanly and buildSystemEndpointStatuses + sanitizeApiUrlForDisplay report truthful states', async () => {
  assert.equal(
    sanitizeApiUrlForDisplay('https://user:secret@api.trailguard.local:8000/?token=leak#frag'),
    'https://api.trailguard.local:8000'
  );

  let failIncidents = true;
  const server = http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', database: 'connected' }));
      return;
    }
    if (req.url === '/api/incidents') {
      if (failIncidents) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'error',
            error: { code: 'incidents_error', message: 'SQLite incidents table unreachable' },
          })
        );
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify([
          {
            incident_id: 'INC-LIVE-5',
            title: 'Live Incident',
            description: 'Live DB record',
            severity: 'high',
            status: 'open',
            created_at: '2026-01-15T15:00:00Z',
            updated_at: '2026-01-15T15:05:00Z',
          },
        ])
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);

  try {
    const health = await checkHealth();
    assert.equal(health.connectionState, 'connected');
    assert.equal(health.database, 'connected');
    assert.ok(health.lastSuccessfulSync);

    const errIncidents = await fetchIncidents();
    assert.equal(errIncidents.dataOrigin, 'none');
    assert.equal(errIncidents.statusCode, 500);
    assert.ok(errIncidents.error?.includes('incidents_error'));

    failIncidents = false;
    const okIncidents = await fetchIncidents();
    assert.equal(okIncidents.dataOrigin, 'backend');
    assert.equal(okIncidents.data.length, 1);

    const endpoints = buildSystemEndpointStatuses({
      health,
      alertsOk: true,
      incidentsOk: false,
      incidentsError: errIncidents.error,
      metricsOk: true,
      lastSuccessfulSync: health.lastSuccessfulSync,
    });
    const incEndpoint = endpoints.find((e) => e.endpoint === '/api/incidents');
    const mlEndpoint = endpoints.find((e) => e.endpoint.includes('/analyze'));
    const soarEndpoint = endpoints.find((e) => e.endpoint.includes('/soar'));
    assert.equal(incEndpoint?.status, 'unavailable');
    assert.equal(mlEndpoint?.status, 'connected');
    assert.equal(soarEndpoint?.status, 'unavailable');
    assert.equal(endpoints.filter((e) => e.status === 'connected').length, 5);
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Day 6 QA: normalizeThreatAnalysisFromApi maps Pavan EventAnalysis RuleBasedInvestigator contract honestly', () => {
  const alert = normalizeAlertFromApi({
    alert_id: 'ALT-9001',
    event_id: 'EVT-RULE-1',
    severity: 'critical',
    title: 'Root SSH Brute Force',
    description: 'Repeated invalid credentials targeting sshd.',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:01:00Z',
  });

  const dossier = normalizeThreatAnalysisFromApi(
    {
      event_id: 'EVT-RULE-1',
      input_event_reference: 'syslog:sshd-auth-fail-991',
      score: 90,
      severity: 'critical',
      model_version: 'severity-priority-v1',
      explanation: 'Rule-based severity priority assigned score 90 from critical classification.',
      recommendations: ['Verify source IP reputation', 'Inspect sshd auth logs'],
      analyzed_at: '2026-01-15T15:02:00Z',
    },
    alert
  );

  assert.equal(dossier.analysisState, 'completed');
  assert.equal(dossier.dataOrigin, 'backend');
  assert.equal(dossier.hasAnomalyScore, true);
  assert.equal(dossier.anomalyScore, 90);
  assert.equal(dossier.rawReference, 'syslog:sshd-auth-fail-991');
  assert.equal(dossier.modelVersion, 'severity-priority-v1');
  assert.equal(dossier.isAiGenerated, false);
  assert.ok(dossier.mlScoreLabel?.includes('Rule-Based Severity Priority Score'));
  assert.deepEqual(dossier.recommendedSteps, ['Verify source IP reputation', 'Inspect sshd auth logs']);
  assert.ok(dossier.generatedAgo.includes('2026-01-15 15:02:00 UTC'));
});

test('Day 6 QA (Mocked API): analyzeEvent distinguishes 404 event_not_found, 404 unimplemented, 400, 401, 403, 500, and 503', async () => {
  let mode: 'event_not_found' | 'not_implemented' | '400' | '401' | '403' | '500' | '503' = 'event_not_found';

  const server = http.createServer((req, res) => {
    const url = req.url || '/';
    res.setHeader('Content-Type', 'application/json');
    if (url === '/api/events/EVT-MISSING/analyze' && mode === 'event_not_found') {
      res.writeHead(404);
      res.end(
        JSON.stringify({
          error: {
            code: 'event_not_found',
            message: "No event exists with event_id 'EVT-MISSING'",
          },
        })
      );
      return;
    }
    if (mode === 'not_implemented') {
      res.writeHead(404);
      res.end(JSON.stringify({ detail: 'Not Found' }));
      return;
    }
    if (mode === '400') {
      res.writeHead(400);
      res.end(JSON.stringify({ error: { code: 'invalid_event', message: 'Invalid event id' } }));
      return;
    }
    if (mode === '401') {
      res.writeHead(401);
      res.end(JSON.stringify({ detail: 'Authentication required' }));
      return;
    }
    if (mode === '403') {
      res.writeHead(403);
      res.end(JSON.stringify({ detail: 'Forbidden scope' }));
      return;
    }
    if (mode === '500') {
      res.writeHead(500);
      res.end(JSON.stringify({ error: { code: 'internal_error', message: 'Unexpected crash' } }));
      return;
    }
    res.writeHead(503);
    res.end(JSON.stringify({ error: { code: 'ai_unavailable', message: 'Missing AI API key' } }));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);

  try {
    mode = 'event_not_found';
    const rNotFound = await analyzeEvent('EVT-MISSING');
    assert.equal(rNotFound.data.analysisState, 'unavailable');
    assert.equal(rNotFound.data.investigationStatus, 'UNAVAILABLE · EVENT NOT IN SECURITY_EVENTS');
    assert.equal(rNotFound.data.errorCode, 'event_not_found');

    mode = 'not_implemented';
    const rUnimpl = await analyzeEvent('EVT-1');
    assert.equal(rUnimpl.data.analysisState, 'unavailable');
    assert.equal(rUnimpl.data.investigationStatus, 'UNAVAILABLE · ENDPOINT NOT IMPLEMENTED');

    mode = '503';
    const r503 = await analyzeEvent('EVT-1');
    assert.equal(r503.data.analysisState, 'unavailable');
    assert.equal(r503.data.investigationStatus, 'UNAVAILABLE · MISSING AI CREDENTIALS');

    for (const errMode of ['400', '401', '403', '500'] as const) {
      mode = errMode;
      const res = await analyzeEvent('EVT-1');
      assert.equal(res.data.analysisState, 'error');
      assert.equal(res.data.statusCode, Number(errMode));
    }
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Day 6 QA: buildGlobalSearchResults excludes synthetic Unattributed host and Unavailable placeholders', () => {
  const liveAlert = normalizeAlertFromApi({
    alert_id: 'ALT-LIVE-1',
    event_id: 'EVT-LIVE-1',
    severity: 'high',
    title: 'Suspicious Token Use',
    description: 'Backend omitted host field',
    status: 'open' as unknown as 'active',
    created_at: '2026-01-15T15:01:00Z',
  });
  const liveInc = normalizeIncidentFromApi({
    incident_id: 'INC-LIVE-1',
    title: 'Escalated Session',
    description: 'Backend omitted host field',
    severity: 'high',
    status: 'open',
    created_at: '2026-01-15T15:01:00Z',
    updated_at: '2026-01-15T15:02:00Z',
  });

  const unattributedResults = buildGlobalSearchResults('Unattributed', [liveAlert], [liveInc]);
  assert.equal(unattributedResults.hosts.length, 0);
  const unavailableResults = buildGlobalSearchResults('Unavailable', [liveAlert], [liveInc]);
  assert.equal(unavailableResults.hosts.length, 0);
});

test('Day 7 Full-Stack: RBAC session bootstrap/login injects Bearer token cleanly and supports SOAR dry-run, notes, audit & ML train', async () => {
  const seenAuthHeaders: string[] = [];

  const server = http.createServer((req, res) => {
    const url = req.url || '/';
    const authHeader = req.headers.authorization || '';
    seenAuthHeaders.push(`${req.method} ${url} :: ${authHeader}`);
    res.setHeader('Content-Type', 'application/json');

    if (url === '/api/auth/status' && req.method === 'GET') {
      res.writeHead(200);
      res.end(JSON.stringify({ bootstrap_required: true, user_count: 0 }));
      return;
    }
    if (url === '/api/auth/bootstrap' && req.method === 'POST') {
      res.writeHead(201);
      res.end(
        JSON.stringify({
          access_token: 'tg-mem-token-123',
          user: {
            user_id: 'USR-1',
            username: 'admin',
            display_name: 'SOC Lead Admin',
            role: 'admin',
          },
        })
      );
      return;
    }
    if (url === '/api/auth/login' && req.method === 'POST') {
      res.writeHead(200);
      res.end(
        JSON.stringify({
          access_token: 'tg-mem-token-456',
          user: {
            user_id: 'USR-2',
            username: 'analyst1',
            display_name: 'Tier 1 Analyst',
            role: 'analyst',
          },
        })
      );
      return;
    }
    if (authHeader !== 'Bearer tg-mem-token-123' && authHeader !== 'Bearer tg-mem-token-456') {
      res.writeHead(401);
      res.end(JSON.stringify({ error: { code: 'unauthorized', message: 'Bearer token required' } }));
      return;
    }
    if (url === '/api/alerts/ALT-1' && req.method === 'PATCH') {
      res.writeHead(200);
      res.end(
        JSON.stringify({
          alert_id: 'ALT-1',
          event_id: 'EVT-1',
          severity: 'high',
          title: 'Cred Dump',
          description: 'Triaged',
          status: 'triaged',
          created_at: '2026-01-15T15:00:00Z',
        })
      );
      return;
    }
    if (url === '/api/incidents' && req.method === 'POST') {
      res.writeHead(201);
      res.end(
        JSON.stringify({
          incident_id: 'INC-700',
          title: 'Escalated Incident',
          description: 'Created from SOC',
          severity: 'critical',
          status: 'open',
          host: 'prod-db-01',
          created_at: '2026-01-15T15:00:00Z',
          updated_at: '2026-01-15T15:00:00Z',
        })
      );
      return;
    }
    if (url === '/api/incidents/INC-700' && req.method === 'PATCH') {
      res.writeHead(200);
      res.end(
        JSON.stringify({
          incident_id: 'INC-700',
          title: 'Escalated Incident',
          description: 'Created from SOC',
          severity: 'critical',
          status: 'resolved',
          host: 'prod-db-01',
          created_at: '2026-01-15T15:00:00Z',
          updated_at: '2026-01-15T15:05:00Z',
        })
      );
      return;
    }
    if (url === '/api/incidents/INC-700/notes' && req.method === 'POST') {
      res.writeHead(201);
      res.end(
        JSON.stringify({
          id: 'NOTE-1',
          content: 'Verified process tree isolation.',
          author: 'SOC Lead Admin',
          timestamp: '2026-01-15T15:06:00Z',
        })
      );
      return;
    }
    if (url === '/api/soar/proposals' && req.method === 'POST') {
      res.writeHead(201);
      res.end(
        JSON.stringify({
          action_id: 'SOAR-901',
          action: 'Isolate prod-db-01',
          target: 'prod-db-01',
          source_ref: 'INC-700',
          requested_by: 'admin',
          execution_mode: 'dry_run',
          risk: 'HIGH',
          status: 'PENDING',
          created_at: '2026-01-15T15:07:00Z',
        })
      );
      return;
    }
    if (url === '/api/soar/SOAR-901/approve' && req.method === 'POST') {
      res.writeHead(200);
      res.end(
        JSON.stringify({
          action_id: 'SOAR-901',
          action: 'Isolate prod-db-01',
          target: 'prod-db-01',
          source_ref: 'INC-700',
          requested_by: 'admin',
          reviewed_by: 'admin',
          execution_mode: 'dry_run',
          risk: 'HIGH',
          status: 'APPROVED_DRY_RUN',
          created_at: '2026-01-15T15:07:00Z',
        })
      );
      return;
    }
    if (url === '/api/soar/queue' && req.method === 'GET') {
      res.writeHead(200);
      res.end(
        JSON.stringify([
          {
            action_id: 'SOAR-901',
            action: 'Isolate prod-db-01',
            target: 'prod-db-01',
            source_ref: 'INC-700',
            requested_by: 'admin',
            reviewed_by: 'admin',
            execution_mode: 'dry_run',
            risk: 'HIGH',
            status: 'APPROVED_DRY_RUN',
            created_at: '2026-01-15T15:07:00Z',
          },
        ])
      );
      return;
    }
    if (url === '/api/audit' && req.method === 'GET') {
      res.writeHead(200);
      res.end(
        JSON.stringify([
          {
            audit_id: 'AUD-1',
            timestamp: '2026-01-15T15:08:00Z',
            actor: 'admin',
            action: 'soar_approved_dry_run',
            target: 'SOAR-901',
            outcome: 'SUCCESS',
            entry_hash: 'abcd1234',
          },
        ])
      );
      return;
    }
    if (url === '/api/ml/train' && req.method === 'POST') {
      res.writeHead(200);
      res.end(
        JSON.stringify({
          trained: true,
          model_version: 'iforest-soc-v1',
          training_samples: 45,
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);
  clearAuthSession();

  try {
    const statusRes = await fetchAuthStatus();
    assert.equal(statusRes.data?.bootstrap_required, true);

    const bootRes = await bootstrapAdmin({
      username: 'admin',
      password: 'Password123!',
      display_name: 'SOC Lead Admin',
    });
    assert.equal(bootRes.data?.user.role, 'admin');
    assert.equal(getAuthSession()?.token, 'tg-mem-token-123');

    const alertRes = await updateAlertStatusApi('ALT-1', 'triaged');
    assert.equal(alertRes.data?.apiStatus, 'triaged');

    const incRes = await createIncidentApi({
      title: 'Escalated Incident',
      description: 'Created from SOC',
      severity: 'critical',
      host: 'prod-db-01',
    });
    assert.equal(incRes.data?.incident_id, 'INC-700');

    const patchInc = await updateIncidentApi('INC-700', { status: 'resolved' });
    assert.equal(patchInc.data?.status, 'resolved');

    const noteRes = await addIncidentNoteApi('INC-700', 'Verified process tree isolation.');
    assert.equal(noteRes.data?.author, 'SOC Lead Admin');

    const soarCreate = await createSoarProposalApi({
      action: 'Isolate prod-db-01',
      target: 'prod-db-01',
      source_ref: 'INC-700',
      risk: 'HIGH',
    });
    assert.equal(soarCreate.data?.status, 'PENDING BACKEND SOAR');

    const soarApprove = await approveSoarActionApi('SOAR-901');
    assert.equal(soarApprove.data?.status, 'APPROVED DRY-RUN');

    const queueRes = await fetchSoarQueueApi();
    assert.equal(queueRes.data[0]?.reviewedBy, 'admin');

    const auditRes = await fetchAuditLogsApi();
    assert.equal(auditRes.data[0]?.id, 'AUD-1');
    assert.equal(auditRes.data[0]?.dataOrigin, 'backend');

    const trainRes = await trainMlModelApi();
    assert.equal(trainRes.data?.trained, true);
    assert.equal(trainRes.data?.model_version, 'iforest-soc-v1');

    const loginRes = await loginUser({ username: 'analyst1', password: 'Password123!' });
    assert.equal(loginRes.data?.user.role, 'analyst');
    assert.ok(seenAuthHeaders.some((h) => h.includes('POST /api/ml/train :: Bearer tg-mem-token-123')));
  } finally {
    clearAuthSession();
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Day 7 Full-Stack: normalizeThreatAnalysisFromApi maps hybrid IsolationForest + MITRE phases + fallback_unconfigured honestly', () => {
  const dossier = normalizeThreatAnalysisFromApi({
    event_id: 'EVT-HYB-1',
    score: 88,
    severity: 'critical',
    model_version: 'iforest-soc-v1',
    explanation: 'Detected LSASS credential dump via IsolationForest and deterministic rules.',
    recommendations: ['Isolate host', 'Reset credentials'],
    is_ai_generated: false,
    ai_provider: 'local_fallback',
    provider_status: 'fallback_unconfigured',
    detection_rules: ['RULE-TG-003'],
    correlated_event_ids: ['EVT-HYB-0', 'EVT-HYB-1'],
    mitre_phases: [
      {
        phase: 'Credential Access',
        code: 'T1003.001',
        title: 'OS Credential Dumping: LSASS Memory',
        detail: 'Matched RULE-TG-003',
        color: 'critical',
      },
    ],
    analyzed_at: '2026-01-15T15:10:00Z',
  });

  assert.equal(dossier.isAiGenerated, false);
  assert.equal(dossier.providerStatus, 'fallback_unconfigured');
  assert.deepEqual(dossier.detectionRules, ['RULE-TG-003']);
  assert.deepEqual(dossier.correlatedEventIds, ['EVT-HYB-0', 'EVT-HYB-1']);
  assert.equal(dossier.mitrePhases.length, 1);
  assert.equal(dossier.mitrePhases[0]?.code, 'T1003.001');
  assert.ok(dossier.mlScoreLabel?.includes('IsolationForest'));
});

test('Final Capability Honesty: connected API without /api/auth, /api/soar, or /health.ml reports unavailable cleanly without fabricating support', async () => {
  const server = http.createServer((req, res) => {
    const url = req.url ?? '/';
    res.setHeader('Content-Type', 'application/json');
    if (url === '/health') {
      res.writeHead(200);
      res.end(JSON.stringify({ status: 'ok', database: 'connected' }));
      return;
    }
    res.writeHead(404);
    res.end(JSON.stringify({ detail: 'Not Found' }));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);
  clearAuthSession();

  try {
    const [health, authStatusRes, soarRes] = await Promise.all([
      checkHealth(),
      fetchAuthStatus(),
      fetchSoarQueueApi(),
    ]);

    assert.equal(health.connectionState, 'connected');
    assert.equal(health.ml, undefined);
    assert.equal(authStatusRes.dataOrigin, 'none');
    assert.equal(authStatusRes.statusCode, 404);
    assert.equal(soarRes.dataOrigin, 'none');
    assert.equal(soarRes.statusCode, 404);

    const endpoints = buildSystemEndpointStatuses({
      health,
      alertsOk: true,
      incidentsOk: true,
      metricsOk: true,
      soarOk: false,
      authAuthenticated: false,
      lastSuccessfulSync: '2026-01-15T15:10:00Z',
    });
    const soarRow = endpoints.find((e) => e.endpoint.includes('/api/soar'));
    const analyzeRow = endpoints.find((e) => e.endpoint.includes('/analyze'));
    assert.equal(soarRow?.status, 'unavailable');
    assert.ok(soarRow?.detail.includes('404'));
    assert.ok(analyzeRow?.detail.includes('Rule-based analysis active'));
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('fetchAllAlerts paginates past 50-alert cap, respects maxAlerts/offset, and reports hasMore accurately', async () => {
  const allRows = Array.from({ length: 135 }, (_, idx) => ({
    alert_id: `ALT-${String(idx + 1).padStart(3, '0')}`,
    event_id: `EVT-${String(idx + 1).padStart(3, '0')}`,
    title: `Alert #${idx + 1}`,
    severity: idx % 2 === 0 ? 'high' : 'medium',
    description: `Telemetry record ${idx + 1}`,
    status: 'open',
    created_at: '2026-12-14T10:00:00Z',
    host: 'DominusVictus',
    source_tool: 'Wazuh',
  }));

  const seenRequests: string[] = [];
  const server = http.createServer((req, res) => {
    const parsed = new URL(req.url ?? '/', 'http://127.0.0.1');
    seenRequests.push(`${parsed.pathname}${parsed.search}`);
    res.setHeader('Content-Type', 'application/json');
    if (parsed.pathname === '/api/alerts') {
      const limit = Number(parsed.searchParams.get('limit') ?? '50');
      const offset = Number(parsed.searchParams.get('offset') ?? '0');
      res.setHeader('X-Total-Count', String(allRows.length));
      res.writeHead(200);
      res.end(JSON.stringify(allRows.slice(offset, offset + limit)));
      return;
    }
    res.writeHead(404);
    res.end(JSON.stringify({ detail: 'Not found' }));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);

  try {
    // Full paginated fetch across 2 pages (100 + 35)
    const fullRes = await fetchAllAlerts({ pageSize: 100, maxAlerts: 500 });
    assert.equal(fullRes.dataOrigin, 'backend');
    assert.equal(fullRes.data.length, 135);
    assert.equal(fullRes.totalCount, 135);
    assert.equal(fullRes.hasMore, false);
    assert.deepEqual(seenRequests, [
      '/api/alerts?limit=100&offset=0',
      '/api/alerts?limit=100&offset=100',
    ]);

    // Capped fetch sets hasMore=true and resumes cleanly with offset
    seenRequests.length = 0;
    const cappedRes = await fetchAllAlerts({ pageSize: 50, maxAlerts: 100 });
    assert.equal(cappedRes.data.length, 100);
    assert.equal(cappedRes.totalCount, 135);
    assert.equal(cappedRes.hasMore, true);
    assert.equal(cappedRes.data[0]?.event_id, 'EVT-001');
    assert.equal(cappedRes.data[99]?.event_id, 'EVT-100');

    const olderRes = await fetchAllAlerts({ pageSize: 50, offset: 100, maxAlerts: 100 });
    assert.equal(olderRes.data.length, 35);
    assert.equal(olderRes.data[0]?.event_id, 'EVT-101');
    assert.equal(olderRes.data[34]?.event_id, 'EVT-135');
    assert.equal(olderRes.hasMore, false);
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('verifyAuthSession validates with /api/auth/me, clears on 401, preserves on transient 503, and timeout constants match Render cold-start thresholds', async () => {
  assert.equal(DEFAULT_API_TIMEOUT_MS, 15_000);
  assert.equal(COLD_START_API_TIMEOUT_MS, 25_000);

  // Mock Web Storage globals to test sessionStorage & localStorage persistence
  const sessionStore = new Map<string, string>();
  const localStore = new Map<string, string>();
  const prevSessionStorage = (globalThis as Record<string, unknown>).sessionStorage;
  const prevLocalStorage = (globalThis as Record<string, unknown>).localStorage;
  (globalThis as Record<string, unknown>).sessionStorage = {
    getItem: (k: string) => sessionStore.get(k) ?? null,
    setItem: (k: string, v: string) => sessionStore.set(k, v),
    removeItem: (k: string) => sessionStore.delete(k),
  };
  (globalThis as Record<string, unknown>).localStorage = {
    getItem: (k: string) => localStore.get(k) ?? null,
    setItem: (k: string, v: string) => localStore.set(k, v),
    removeItem: (k: string) => localStore.delete(k),
  };

  let authMode: 'valid' | 'transient_503' | 'expired_401' = 'valid';
  const server = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/api/auth/me' && req.method === 'GET') {
      if (authMode === 'valid') {
        assert.equal(req.headers.authorization, 'Bearer tok-valid-1');
        res.writeHead(200);
        res.end(
          JSON.stringify({
            user_id: 'USR-1',
            username: 'pavan-soc',
            role: 'admin',
            display_name: 'Pavan Admin',
          })
        );
        return;
      }
      if (authMode === 'transient_503') {
        res.writeHead(503);
        res.end(JSON.stringify({ detail: 'Waking up' }));
        return;
      }
      res.writeHead(401);
      res.end(
        JSON.stringify({
          status: 'error',
          error: { code: 'invalid_token', message: 'Token expired' },
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  const testUrl = `http://127.0.0.1:${addr.port}`;

  try {
    setRuntimeApiBaseUrl(testUrl);
    assert.equal(localStore.get('trailguard.api_base_url'), testUrl);
    assert.equal(getApiBaseUrl(), testUrl);

    setAuthSession({
      token: 'tok-valid-1',
      user: {
        user_id: 'USR-1',
        username: 'pavan-soc',
        role: 'analyst',
        display_name: 'Old Name',
      },
    });
    assert.ok(sessionStore.has('trailguard.auth_session'));

    // 1. Valid /api/auth/me refreshes user metadata
    const validRes = await verifyAuthSession();
    assert.equal(validRes.dataOrigin, 'backend');
    assert.equal(validRes.data?.role, 'admin');
    assert.equal(getAuthSession()?.user.display_name, 'Pavan Admin');

    // 2. Transient 503 preserves active session
    authMode = 'transient_503';
    const transientRes = await verifyAuthSession();
    assert.equal(transientRes.statusCode, 503);
    assert.equal(getAuthSession()?.token, 'tok-valid-1');
    assert.ok(sessionStore.has('trailguard.auth_session'));

    // 3. Explicit 401 clears session from memory and sessionStorage
    authMode = 'expired_401';
    const expiredRes = await verifyAuthSession();
    assert.equal(expiredRes.statusCode, 401);
    assert.equal(getAuthSession(), null);
    assert.equal(sessionStore.has('trailguard.auth_session'), false);
  } finally {
    clearAuthSession();
    setRuntimeApiBaseUrl('');
    (globalThis as Record<string, unknown>).sessionStorage = prevSessionStorage;
    (globalThis as Record<string, unknown>).localStorage = prevLocalStorage;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Production Readiness: formatDatabaseLabel returns accurate engine name or neutral fallback', () => {
  assert.equal(formatDatabaseLabel('postgresql'), 'PostgreSQL');
  assert.equal(formatDatabaseLabel('PostgreSQL 16'), 'PostgreSQL');
  assert.equal(formatDatabaseLabel('postgres'), 'PostgreSQL');
  assert.equal(formatDatabaseLabel('sqlite'), 'SQLite');
  assert.equal(formatDatabaseLabel('SQLite3'), 'SQLite');
  assert.equal(formatDatabaseLabel(''), 'Backend Database');
  assert.equal(formatDatabaseLabel(undefined), 'Backend Database');
  assert.equal(formatDatabaseLabel(null), 'Backend Database');
  assert.equal(formatDatabaseLabel('unknown_engine'), 'Backend Database');
});

test('Production Readiness: computeRbacPermissions enforces strict backend Analyst vs Admin separation', () => {
  const mkSession = (role: 'admin' | 'analyst' | 'viewer') => ({
    token: 'tok-test',
    user: { user_id: 'U-1', username: role, display_name: role, role },
  });

  // Anonymous
  const anon = computeRbacPermissions({ session: null, authSupported: true, backendConnected: true });
  assert.equal(anon.isAuthenticated, false);
  assert.equal(anon.canAnalystMutate, false);
  assert.equal(anon.canAdminMutate, false);
  assert.equal(anon.canReadAudit, false);
  assert.equal(anon.canReadSoar, false);
  assert.equal(anon.canApproveOrRejectSoar, false);
  assert.equal(anon.canRollbackSoar, false);
  assert.equal(anon.canTrainMl, false);

  // Viewer
  const viewer = computeRbacPermissions({ session: mkSession('viewer'), authSupported: true, backendConnected: true });
  assert.equal(viewer.isAuthenticated, true);
  assert.equal(viewer.canAnalystMutate, false);
  assert.equal(viewer.canReadAudit, false);
  assert.equal(viewer.canReadSoar, false);
  assert.equal(viewer.canApproveOrRejectSoar, false);
  assert.equal(viewer.canRollbackSoar, false);
  assert.equal(viewer.canTrainMl, false);

  // Analyst: can triage, read audit/SOAR, run benchmarks — CANNOT approve/reject/rollback SOAR or train ML
  const analyst = computeRbacPermissions({ session: mkSession('analyst'), authSupported: true, backendConnected: true });
  assert.equal(analyst.canAnalystMutate, true);
  assert.equal(analyst.canReadAudit, true);
  assert.equal(analyst.canReadSoar, true);
  assert.equal(analyst.canRunBenchmarks, true);
  assert.equal(analyst.canAdminMutate, false);
  assert.equal(analyst.canApproveOrRejectSoar, false);
  assert.equal(analyst.canRollbackSoar, false);
  assert.equal(analyst.canTrainMl, false);

  // Admin: full permissions when connected & authSupported
  const admin = computeRbacPermissions({ session: mkSession('admin'), authSupported: true, backendConnected: true });
  assert.equal(admin.canAnalystMutate, true);
  assert.equal(admin.canAdminMutate, true);
  assert.equal(admin.canApproveOrRejectSoar, true);
  assert.equal(admin.canRollbackSoar, true);
  assert.equal(admin.canTrainMl, true);

  // Admin while disconnected: all mutations locked
  const offlineAdmin = computeRbacPermissions({ session: mkSession('admin'), authSupported: true, backendConnected: false });
  assert.equal(offlineAdmin.canAnalystMutate, false);
  assert.equal(offlineAdmin.canApproveOrRejectSoar, false);
  assert.equal(offlineAdmin.canRollbackSoar, false);
  assert.equal(offlineAdmin.canTrainMl, false);

  // Admin while auth unsupported: locked
  const unsupported = computeRbacPermissions({ session: mkSession('admin'), authSupported: false, backendConnected: true });
  assert.equal(unsupported.isAuthenticated, false);
  assert.equal(unsupported.canAdminMutate, false);
});

test('Production Readiness: buildCapabilityMatrix reports all 10 capabilities honestly across states', () => {
  // Unconfigured offline
  const unconfigured = buildCapabilityMatrix({
    health: {
      connectionState: 'disconnected',
      database: undefined,
      databaseBackend: undefined,
      latencyMs: null,
      error: 'VITE_API_BASE_URL unset',
      apiBaseUrl: 'Not configured',
    },
    authSupported: false,
    isAuthenticated: false,
    alertsOk: null,
    incidentsOk: null,
    soarSupported: false,
    streamState: 'disconnected',
  });
  assert.equal(unconfigured.length, 10);
  assert.ok(unconfigured.every((c) => c.state === 'not_configured'));
  assert.ok(unconfigured.some((c) => c.label === 'Backend Database Connectivity'));

  // Connected PostgreSQL, provisional ML, no external LLM, unauthenticated, polling fallback
  const partial = buildCapabilityMatrix({
    health: {
      connectionState: 'connected',
      database: 'connected',
      databaseBackend: 'postgresql',
      latencyMs: 18,
      error: null,
      apiBaseUrl: 'https://api.example.com',
      ml: { model_version: 'iforest-v1', is_provisional: true, training_samples: 0 },
      ai: { configured: false, provider: 'local', model: 'local' },
      auth: { configured: true, persistent_secret: true },
    },
    authSupported: true,
    isAuthenticated: false,
    alertsOk: true,
    incidentsOk: true,
    soarSupported: true,
    streamState: 'polling',
  });
  const byId = Object.fromEntries(partial.map((c) => [c.id, c]));
  assert.equal(byId.database.label, 'PostgreSQL Connectivity');
  assert.equal(byId.database.state, 'operational');
  assert.equal(byId.auth.state, 'auth_required');
  assert.equal(byId.soar.state, 'auth_required');
  assert.equal(byId.anomaly.state, 'degraded');
  assert.equal(byId.ai.state, 'degraded');
  assert.equal(byId.sse.state, 'degraded');
  assert.equal(byId.ingestion.state, 'operational');
  assert.equal(byId.normalization.state, 'operational');
  assert.equal(byId.detection.state, 'operational');
  assert.equal(byId.correlation.state, 'operational');

  // Connected live SSE + trained ML + configured AI + authenticated live Wazuh SOAR
  const full = buildCapabilityMatrix({
    health: {
      connectionState: 'connected',
      database: 'connected',
      databaseBackend: 'postgresql',
      latencyMs: 12,
      error: null,
      apiBaseUrl: 'https://api.example.com',
      ml: { model_version: 'iforest-v2', is_provisional: false, training_samples: 2500 },
      ai: { configured: true, provider: 'gemini', model: 'gemini-2.5-flash' },
      auth: { configured: true, persistent_secret: true },
    },
    authSupported: true,
    isAuthenticated: true,
    userRole: 'admin',
    alertsOk: true,
    incidentsOk: true,
    soarSupported: true,
    soarConfig: {
      mode: 'live',
      wazuh_api_configured: true,
      default_agent_id_set: true,
      verify_ssl: true,
      supported_actions: ['firewall-drop'],
      allowlist_counts: { ips: 2, users: 1, hosts: 1 },
      allow_private_ip_block: false,
    },
    streamState: 'connected',
  });
  assert.ok(full.every((c) => c.state === 'operational'));
});

test('Production Readiness: deduplicateAlerts merges records without duplicates and preserves latest state', () => {
  const existing = INITIAL_ALERTS.slice(0, 2);
  const updatedFirst = { ...existing[0], status: 'triaged' as const };
  const brandNew = INITIAL_ALERTS[2];
  const merged = deduplicateAlerts(existing, [updatedFirst, brandNew]);
  assert.equal(merged.length, 3);
  const foundUpdated = merged.find((a) => a.event_id === existing[0].event_id);
  assert.equal(foundUpdated?.status, 'triaged');
});

test('Production Readiness: checkHealth reads database_backend dynamically without hardcoded SQLite label', async () => {
  let backendField: string | undefined = 'postgresql';
  const server = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/health') {
      res.writeHead(200);
      res.end(
        JSON.stringify({
          status: 'ok',
          database: 'connected',
          ...(backendField ? { database_backend: backendField } : {}),
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);

  try {
    const pgHealth = await checkHealth();
    assert.equal(pgHealth.databaseBackend, 'postgresql');
    assert.ok(pgHealth.message.includes('PostgreSQL'));
    assert.ok(pgHealth.tools.some((t) => t.name === 'PostgreSQL'));

    backendField = undefined;
    const unknownHealth = await checkHealth();
    assert.ok(unknownHealth.message.includes('Backend Database'));
    assert.ok(unknownHealth.tools.some((t) => t.name === 'Backend Database'));
  } finally {
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Production Readiness (Mocked SSE): subscribeToLiveEvents handles connected, Bearer header, 401 expiry, 404 fallback, reconnect recovery, and cleanup', async () => {
  let mode: 'stream' | '401' | '404' | 'flaky_503' = 'stream';
  let requestCount = 0;
  let seenAuthHeader = '';
  let seenUrl = '';
  let flakyHits = 0;

  const server = http.createServer((req, res) => {
    requestCount += 1;
    seenUrl = req.url || '';
    seenAuthHeader = String(req.headers.authorization || '');

    if (mode === '401') {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ detail: 'Unauthorized' }));
      return;
    }
    if (mode === '404') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ detail: 'Not Found' }));
      return;
    }
    if (mode === 'flaky_503') {
      flakyHits += 1;
      if (flakyHits === 1) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ detail: 'Temporary restart' }));
        return;
      }
    }

    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    res.write(`data: ${JSON.stringify({ type: 'alert_created', data: { event_id: 'EVT-SSE-1' } })}\n\n`);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);
  setAuthSession({
    token: 'secret-bearer-token-sse',
    user: { user_id: 'U-9', username: 'admin', display_name: 'Admin', role: 'admin' },
  });

  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

  try {
    // 1. Connected SSE receives event and sends Bearer token in header (not query string)
    const states1: string[] = [];
    const events1: string[] = [];
    const unsub1 = subscribeToLiveEvents(
      (msg) => events1.push(msg.type),
      undefined,
      { onStateChange: (s) => states1.push(s), initialRetryDelayMs: 50, maxBackoffMs: 120 }
    );
    await wait(120);
    unsub1();
    assert.equal(seenUrl, '/api/stream');
    assert.equal(seenUrl.includes('token='), false);
    assert.equal(seenAuthHeader, 'Bearer secret-bearer-token-sse');
    assert.ok(states1.includes('connected'));
    assert.equal(states1[states1.length - 1], 'disconnected');
    assert.deepEqual(events1, ['alert_created']);

    // 2. 401 triggers onUnauthorized, enters polling fallback, and stops retrying
    mode = '401';
    requestCount = 0;
    let unauthorizedCalled = false;
    const states2: string[] = [];
    const unsub2 = subscribeToLiveEvents(
      () => {},
      undefined,
      {
        onStateChange: (s) => states2.push(s),
        onUnauthorized: () => {
          unauthorizedCalled = true;
        },
        initialRetryDelayMs: 40,
        maxBackoffMs: 80,
      }
    );
    await wait(180);
    unsub2();
    assert.equal(unauthorizedCalled, true);
    assert.equal(requestCount, 1);
    assert.ok(states2.includes('polling'));

    // 3. 404 enters polling fallback without retrying
    mode = '404';
    requestCount = 0;
    const states3: string[] = [];
    const unsub3 = subscribeToLiveEvents(
      () => {},
      undefined,
      { onStateChange: (s) => states3.push(s), initialRetryDelayMs: 40, maxBackoffMs: 80 }
    );
    await wait(180);
    unsub3();
    assert.equal(requestCount, 1);
    assert.ok(states3.includes('polling'));

    // 4. Transient 503 emits reconnecting then recovers to connected
    mode = 'flaky_503';
    flakyHits = 0;
    const states4: string[] = [];
    const unsub4 = subscribeToLiveEvents(
      () => {},
      undefined,
      { onStateChange: (s) => states4.push(s), initialRetryDelayMs: 50, maxBackoffMs: 120 }
    );
    await wait(240);
    unsub4();
    assert.ok(states4.includes('reconnecting'));
    assert.ok(states4.includes('connected'));
    assert.equal(states4[states4.length - 1], 'disconnected');
  } finally {
    clearAuthSession();
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('UX helpers: SEVERITY_GUIDES and getSeverityGuide return static Tailwind classes and plain-language summaries', () => {
  const severities = ['critical', 'high', 'medium', 'low'] as const;
  assert.equal(SEVERITY_GUIDES.length, 4);

  for (const sev of severities) {
    const guide = getSeverityGuide(sev);
    assert.equal(guide.severity, sev);
    assert.ok(guide.label.length > 0);
    assert.ok(guide.actionSummary.length > 0);
    assert.ok(guide.plainDescription.length > 10);
    assert.equal(guide.toneClass, `text-severity-${sev}`);
    assert.equal(guide.bgClass, `bg-severity-${sev}/10`);
    assert.equal(guide.dotClass, `bg-severity-${sev}`);
  }

  // Fallback for unexpected severity returns medium guide
  const fallback = getSeverityGuide('unknown' as 'medium');
  assert.equal(fallback.severity, 'medium');
});

test('UX helpers: ONBOARDING_STEPS defines 7 sequential steps mapped to valid NavSection routes', () => {
  const validRoutes = new Set<NavSection>([
    'dashboard',
    'threat-detection',
    'incidents',
    'ai-investigation',
    'response-queue',
    'log-management',
    'performance',
    'audit-trail',
    'settings',
  ]);

  assert.equal(ONBOARDING_STEPS.length, 7);
  ONBOARDING_STEPS.forEach((step, idx) => {
    assert.equal(step.stepNumber, idx + 1);
    assert.ok(step.title.length > 0);
    assert.ok(step.description.length > 15);
    assert.ok(step.tip.length > 5);
    assert.ok(validRoutes.has(step.section), `Invalid route section: ${step.section}`);
  });
});

test('UX helpers: partitionResponseQueue separates pending approval, high-impact Tier 2, and history accurately', () => {
  const sampleQueue: ResponseQueueItem[] = [
    {
      id: 'RQ-1',
      action: 'Block IP 203.0.113.9',
      target: 'edge-gw-01',
      risk: 'HIGH',
      status: 'PENDING BACKEND SOAR',
      sourceRef: 'EVT-101',
      requestedBy: 'analyst@trailguard',
      timestamp: '2026-01-15T15:00:00Z',
    },
    {
      id: 'RQ-2',
      action: 'Revoke temporary token',
      target: 'user:deploy',
      risk: 'MEDIUM',
      status: 'PENDING BACKEND SOAR',
      sourceRef: 'EVT-102',
      requestedBy: 'analyst@trailguard',
      timestamp: '2026-01-15T15:01:00Z',
    },
    {
      id: 'RQ-3',
      action: 'Isolate workstation',
      target: 'ws-04',
      risk: 'HIGH',
      status: 'EXECUTED',
      sourceRef: 'EVT-103',
      requestedBy: 'admin@trailguard',
      timestamp: '2026-01-15T14:55:00Z',
    },
    {
      id: 'RQ-4',
      action: 'Quarantine file',
      target: 'app-02',
      risk: 'LOW',
      status: 'REJECTED',
      sourceRef: 'EVT-104',
      requestedBy: 'analyst@trailguard',
      timestamp: '2026-01-15T14:50:00Z',
    },
  ];

  const buckets = partitionResponseQueue(sampleQueue);
  assert.deepEqual(
    buckets.pendingApproval.map((i) => i.id),
    ['RQ-1', 'RQ-2']
  );
  assert.deepEqual(
    buckets.highImpactTier2.map((i) => i.id),
    ['RQ-1']
  );
  assert.deepEqual(
    buckets.actionHistory.map((i) => i.id),
    ['RQ-3', 'RQ-4']
  );
});

test('UX helpers: getOnboardingStorageKey scopes onboarding completion per user id', () => {
  assert.equal(getOnboardingStorageKey('user-42'), 'trailguard-onboarding-done:user-42');
  assert.equal(getOnboardingStorageKey(null), 'trailguard-onboarding-done:default');
  assert.equal(getOnboardingStorageKey(undefined), 'trailguard-onboarding-done:default');
});

test('SSE 403 emits forbidden + onForbidden distinctly from 405 polling fallback and surfaces access-denied capability copy', async () => {
  let mode: '403' | '405' = '403';
  let hits = 0;

  const server = http.createServer((req, res) => {
    if (req.url === '/api/stream') {
      hits += 1;
      res.writeHead(mode === '403' ? 403 : 405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ detail: mode === '403' ? 'Forbidden' : 'Method Not Allowed' }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  setRuntimeApiBaseUrl(`http://127.0.0.1:${addr.port}`);
  setAuthSession({
    token: 'role-limited-token',
    user: {
      user_id: 'u-1',
      username: 'analyst1',
      display_name: 'Analyst One',
      role: 'analyst',
    },
  });

  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

  try {
    const states403: string[] = [];
    let forbiddenCalls = 0;
    const unsub403 = subscribeToLiveEvents(
      () => {},
      undefined,
      {
        onStateChange: (s) => states403.push(s),
        onForbidden: () => {
          forbiddenCalls += 1;
        },
        initialRetryDelayMs: 40,
        maxBackoffMs: 80,
      }
    );
    await wait(160);
    unsub403();
    assert.equal(hits, 1);
    assert.equal(forbiddenCalls, 1);
    assert.ok(states403.includes('forbidden'));
    assert.equal(states403.includes('polling'), false);

    mode = '405';
    hits = 0;
    const states405: string[] = [];
    const unsub405 = subscribeToLiveEvents(
      () => {},
      undefined,
      {
        onStateChange: (s) => states405.push(s),
        initialRetryDelayMs: 40,
        maxBackoffMs: 80,
      }
    );
    await wait(160);
    unsub405();
    assert.equal(hits, 1);
    assert.ok(states405.includes('polling'));

    const caps = buildCapabilityMatrix({
      health: {
        connectionState: 'connected',
        database: 'connected',
        databaseBackend: 'postgresql',
        latencyMs: 12,
        apiBaseUrl: `http://127.0.0.1:${addr.port}`,
      },
      authSupported: true,
      isAuthenticated: true,
      userRole: 'analyst',
      alertsOk: true,
      incidentsOk: true,
      soarSupported: true,
      streamState: 'forbidden',
    });
    const sseCap = caps.find((c) => c.id === 'sse');
    assert.equal(sseCap?.state, 'unavailable');
    assert.ok(sseCap?.detail.includes('403'));
  } finally {
    clearAuthSession();
    setRuntimeApiBaseUrl('');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});


