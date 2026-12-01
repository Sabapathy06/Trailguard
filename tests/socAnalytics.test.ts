import test from 'node:test';
import assert from 'node:assert/strict';
import { INITIAL_ALERTS, INITIAL_INCIDENTS } from '../src/data/mockSocData';
import {
  computeDashboardMetrics,
  filterAlerts,
  filterAlertsByTimeRange,
  sortAlerts,
} from '../src/utils/socAnalytics';
import {
  analyzeEvent,
  checkHealth,
  fetchAlerts,
  fetchMetrics,
  normalizeAlertFromApi,
  normalizeIncidentFromApi,
  normalizeMetricsFromApi,
  setRuntimeApiBaseUrl,
} from '../src/services/trailguardApi';

test('filterAlertsByTimeRange filters alerts by 1h, 24h, and 7d correctly', () => {
  const oneHour = filterAlertsByTimeRange(INITIAL_ALERTS, '1h');
  const twentyFourHours = filterAlertsByTimeRange(INITIAL_ALERTS, '24h');
  const sevenDays = filterAlertsByTimeRange(INITIAL_ALERTS, '7d');

  assert.ok(oneHour.length < twentyFourHours.length);
  assert.ok(twentyFourHours.length < sevenDays.length);
  assert.equal(sevenDays.length, INITIAL_ALERTS.length);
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

test('filterAlerts matches raw_reference, event_id, severity, and simulation tab', () => {
  const byRawRef = filterAlerts(INITIAL_ALERTS, { query: 'syslog_auth_log_4091' });
  assert.equal(byRawRef.length, 1);
  assert.equal(byRawRef[0].event_id, 'EVT-92810-TG');

  const simOnly = filterAlerts(INITIAL_ALERTS, { tab: 'simulation' });
  assert.equal(simOnly.length, 1);
  assert.equal(simOnly[0].isSimulated, true);
});

test('API normalizers hydrate sparse FastAPI JSON payloads safely into full UI records', () => {
  const minimalAlert = normalizeAlertFromApi({
    event_id: 'EVT-LIVE-101',
    timestamp: '2025-05-19 10:00:00',
    host: 'edge-proxy-01.corp',
    source_tool: 'Zeek Network',
    event_type: 'Anomalous TLS Beacon',
    severity: 'high',
    description: 'Outbound TLS beacon on non-standard port',
    status: 'active',
  });
  assert.equal(minimalAlert.event_id, 'EVT-LIVE-101');
  assert.equal(minimalAlert.dataOrigin, 'backend');
  assert.equal(minimalAlert.sourceKey, 'zeek');
  assert.equal(minimalAlert.hostKey, 'edge-proxy-01');
  assert.equal(minimalAlert.attributes.originIp, 'Pending enrichment');

  const minimalIncident = normalizeIncidentFromApi({
    incident_id: 'INC-LIVE-01',
    title: 'Suspicious Root Shell on Bastion',
    severity: 'critical',
    status: 'open',
    timestamp: '2025-05-19 10:05:00 UTC',
    description: 'Unscheduled privilege escalation from external SSH hop',
  });
  assert.equal(minimalIncident.id, 'INC-LIVE-01');
  assert.equal(minimalIncident.incident_id, 'INC-LIVE-01');
  assert.equal(minimalIncident.priority, 'CRITICAL P1');
  assert.equal(minimalIncident.statusLabel, 'OPEN');
  assert.equal(minimalIncident.dataOrigin, 'backend');

  const minimalMetrics = normalizeMetricsFromApi(
    {
      total_events: 120,
      total_alerts: 14,
      critical_alerts: 2,
      high_alerts: 4,
      medium_alerts: 5,
      low_alerts: 3,
    },
    INITIAL_ALERTS,
    INITIAL_INCIDENTS,
    '24h'
  );
  assert.equal(minimalMetrics.total_events, 120);
  assert.equal(minimalMetrics.total_alerts, 14);
  assert.equal(minimalMetrics.critical_alerts, 2);
  assert.equal(minimalMetrics.severityCounts.high, 4);
  assert.equal(minimalMetrics.dataOrigin, 'backend');
  assert.equal(minimalMetrics.donutSegments.length, 4);
});

test('trailguardApi falls back gracefully to labelled sample data when unconfigured or unavailable', async () => {
  setRuntimeApiBaseUrl('');
  const healthUnconfigured = await checkHealth();
  assert.equal(healthUnconfigured.connectionState, 'disconnected');
  assert.equal(healthUnconfigured.connection_status, 'disconnected');
  assert.equal(healthUnconfigured.service_name, 'TrailGuard FastAPI Backend');
  assert.ok(healthUnconfigured.last_updated.length > 0);
  assert.equal(healthUnconfigured.dataOrigin, 'sample');

  const alertsRes = await fetchAlerts();
  assert.equal(alertsRes.dataOrigin, 'sample');
  assert.equal(alertsRes.connectionState, 'disconnected');
  assert.equal(alertsRes.data.length, INITIAL_ALERTS.length);

  const metricsRes = await fetchMetrics(INITIAL_ALERTS, INITIAL_INCIDENTS, '7d');
  assert.equal(metricsRes.dataOrigin, 'sample');
  assert.equal(metricsRes.connectionState, 'disconnected');
  assert.equal(metricsRes.data.total_alerts, INITIAL_ALERTS.length);

  setRuntimeApiBaseUrl('http://127.0.0.1:59999');
  const healthUnavailable = await checkHealth();
  assert.equal(healthUnavailable.connectionState, 'disconnected');
  assert.equal(healthUnavailable.connection_status, 'disconnected');
  assert.equal(healthUnavailable.dataOrigin, 'sample');

  const unreachableAlerts = await fetchAlerts();
  assert.equal(unreachableAlerts.connectionState, 'disconnected');
  assert.equal(unreachableAlerts.dataOrigin, 'sample');
  assert.equal(unreachableAlerts.data.length, INITIAL_ALERTS.length);

  setRuntimeApiBaseUrl('');
  const analysis = await analyzeEvent('EVT-92807-TG');
  assert.equal(analysis.dataOrigin, 'sample');
  assert.equal(analysis.connectionState, 'disconnected');
  assert.equal(analysis.data.isAiGenerated, true);
  assert.equal(analysis.data.eventId, 'EVT-92807-TG');
});
