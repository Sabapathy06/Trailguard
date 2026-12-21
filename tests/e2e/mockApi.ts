import type { Page, Route } from '@playwright/test';

export type MockRole = 'admin' | 'analyst' | 'viewer' | 'guest';

export interface MockApiOptions {
  role?: MockRole;
  sseStatus?: 200 | 401 | 403 | 404 | 405;
  aiStatus?: 200 | 503;
  authMeStatus?: 200 | 401;
  loginFail?: boolean;
  alertsFailOnce?: boolean;
  approveFailStatus?: 403 | 500;
  emptyData?: boolean;
}

const agoIso = (mins: number) =>
  new Date(Date.now() - mins * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z');

export const MOCK_ALERTS = [
  {
    alert_id: 'ALT-1001',
    event_id: 'EVT-1001',
    title: 'Suspicious SSH brute-force burst',
    event_type: 'SSH Brute Force',
    severity: 'critical',
    description:
      '42 failed SSH login attempts from 203.0.113.19 targeting root on prod-auth-01 within 90 seconds.',
    status: 'open',
    host: 'prod-auth-01',
    source_tool: 'Wazuh',
    raw_reference: 'wazuh:ssh:4091',
    origin_ip: '203.0.113.19',
    user_target: 'root',
    anomaly_score: 0.96,
    model_version: 'iforest-v2.1',
    mitre_technique: 'T1110.001 Password Guessing',
    created_at: agoIso(8),
  },
  {
    alert_id: 'ALT-1002',
    event_id: 'EVT-1002',
    title: 'Privilege escalation via sudoedit',
    event_type: 'Privilege Escalation',
    severity: 'high',
    description:
      'Unexpected sudoedit invocation by service account deploy-bot outside maintenance window.',
    status: 'open',
    host: 'k8s-node-03',
    source_tool: 'Sysmon',
    raw_reference: 'sysmon:evt:7721',
    origin_ip: '10.20.4.18',
    user_target: 'deploy-bot',
    anomaly_score: 0.87,
    model_version: 'iforest-v2.1',
    mitre_technique: 'T1548.003 Sudo and Sudo Caching',
    created_at: agoIso(32),
  },
  {
    alert_id: 'ALT-1003',
    event_id: 'EVT-1003',
    title: 'Outbound port scan probe',
    event_type: 'Network Discovery',
    severity: 'medium',
    description: 'Internal workstation probed 18 SMB ports across VLAN 40.',
    status: 'open',
    host: 'ws-fin-12',
    source_tool: 'Suricata',
    raw_reference: 'suricata:sid:2010935',
    origin_ip: '10.40.1.22',
    user_target: 'j.patel',
    anomaly_score: 0.62,
    model_version: 'iforest-v2.1',
    mitre_technique: 'T1046 Network Service Discovery',
    created_at: agoIso(120),
  },
];

export const MOCK_INCIDENTS = [
  {
    incident_id: 'INC-2001',
    title: 'SSH Credential Attack on prod-auth-01',
    description: 'Correlated SSH password guessing followed by sudoedit execution.',
    severity: 'critical',
    status: 'investigating',
    host: 'prod-auth-01',
    assignee: 'S. Nair (Lead Analyst)',
    linked_event_id: 'EVT-1001',
    anomaly_score: 0.96,
    tactics: ['TA0006 Credential Access', 'TA0004 Privilege Escalation'],
    recommendation: 'Block 203.0.113.19 at edge firewall and verify authorized_keys integrity.',
    timeline: [
      {
        timestamp: agoIso(32),
        title: 'Sudoedit invoked',
        badge: 'Sysmon',
        severity: 'high',
        description: 'deploy-bot invoked sudoedit.',
      },
      {
        timestamp: agoIso(8),
        title: 'SSH brute force spike',
        badge: 'Wazuh',
        severity: 'critical',
        description: '42 failed logins from 203.0.113.19.',
      },
    ],
    notes: [
      {
        id: 'N-1',
        author: 'S. Nair',
        content: 'Verified no interactive shell established yet.',
        created_at: agoIso(5),
      },
    ],
    created_at: agoIso(30),
    updated_at: agoIso(4),
  },
];

export const MOCK_SOAR_QUEUE = [
  {
    action_id: 'SOAR-901',
    action: 'Block source IP 203.0.113.19',
    target: '203.0.113.19',
    source_ref: 'EVT-1001',
    requested_by: 'correlation-engine',
    risk: 'HIGH',
    status: 'PENDING',
    execution_mode: 'dry_run',
    action_kind: 'block_ip',
    can_rollback: true,
    created_at: agoIso(7),
  },
  {
    action_id: 'SOAR-890',
    action: 'Block confirmed scanner IP',
    target: '198.51.100.77',
    source_ref: 'EVT-0990',
    requested_by: 'admin',
    reviewed_by: 'admin',
    risk: 'HIGH',
    status: 'EXECUTED',
    execution_mode: 'dry_run',
    action_kind: 'block_ip',
    can_rollback: true,
    created_at: agoIso(180),
  },
];

export const MOCK_API_ORIGIN = 'http://mock-fastapi.local';

export async function seedMockSession(page: Page, role: MockRole, apiOrigin = MOCK_API_ORIGIN) {
  await page.addInitScript(
    ({ roleVal, origin }) => {
      localStorage.setItem('trailguard.api_base_url', origin);
      if (roleVal === 'admin') {
        localStorage.removeItem('trailguard-onboarding-done:u-admin-1');
        sessionStorage.setItem(
          'trailguard.auth_session',
          JSON.stringify({
            token: 'mock-admin-token-e2e',
            user: {
              user_id: 'u-admin-1',
              username: 'admin',
              role: 'admin',
              display_name: 'Alex Morgan',
            },
          })
        );
      } else if (roleVal === 'analyst') {
        localStorage.setItem('trailguard-onboarding-done:u-analyst-1', '1');
        sessionStorage.setItem(
          'trailguard.auth_session',
          JSON.stringify({
            token: 'mock-analyst-token-e2e',
            user: {
              user_id: 'u-analyst-1',
              username: 'analyst',
              role: 'analyst',
              display_name: 'S. Nair',
            },
          })
        );
      } else if (roleVal === 'viewer') {
        localStorage.setItem('trailguard-onboarding-done:u-viewer-1', '1');
        sessionStorage.setItem(
          'trailguard.auth_session',
          JSON.stringify({
            token: 'mock-viewer-token-e2e',
            user: {
              user_id: 'u-viewer-1',
              username: 'viewer',
              role: 'viewer',
              display_name: 'R. Verma',
            },
          })
        );
      } else {
        sessionStorage.removeItem('trailguard.auth_session');
      }
    },
    { roleVal: role, origin: apiOrigin }
  );
}

export async function installMockFastApi(page: Page, options: MockApiOptions = {}) {
  const role = options.role ?? 'admin';
  const sseStatus = options.sseStatus ?? 200;
  const aiStatus = options.aiStatus ?? 200;
  const authMeStatus = options.authMeStatus ?? 200;
  const alerts = options.emptyData ? [] : [...MOCK_ALERTS];
  const incidents: Array<Partial<(typeof MOCK_INCIDENTS)[number]> & { incident_id: string; notes: Array<{ id: string; author: string; content: string; created_at: string }>; timeline: Array<{ timestamp: string; title: string; badge: string; severity: string; description: string }> }> = options.emptyData
    ? []
    : structuredClone(MOCK_INCIDENTS);
  const soarQueue = options.emptyData ? [] : structuredClone(MOCK_SOAR_QUEUE);
  const createdUsernames = new Set<string>(['admin', 'analyst', 'viewer']);
  let lastLoggedInUsername: string | null = null;
  let alertsFailedOnce = false;

  const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Ingest-Token',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, PUT, DELETE, OPTIONS',
    'Access-Control-Expose-Headers': 'X-Total-Count, X-Limit, X-Offset',
  };

  const fulfillJson = (route: Route, status: number, body: unknown, extra: Record<string, string> = {}) =>
    route.fulfill({
      status,
      contentType: 'application/json',
      headers: { ...corsHeaders, ...extra },
      body: JSON.stringify(body),
    });

  await page.route(`${MOCK_API_ORIGIN}/**`, async (route) => {
    const req = route.request();
    if (req.method() === 'OPTIONS') {
      await route.fulfill({ status: 204, headers: corsHeaders });
      return;
    }

    const url = new URL(req.url());
    const path = url.pathname;

    if (path === '/health') {
      return fulfillJson(route, 200, {
        status: 'ok',
        database: 'connected',
        database_backend: 'postgresql',
        ml: { trained: true, model_version: 'iforest-v2.1', samples_trained: 1420 },
      });
    }
    if (path === '/api/auth/status') {
      return fulfillJson(route, 200, { initialized: true, bootstrap_required: false });
    }
    if (path === '/api/auth/login' && req.method() === 'POST') {
      if (options.loginFail) {
        return fulfillJson(route, 401, {
          detail: {
            status: 'error',
            error: { code: 'invalid_credentials', message: 'Invalid username or password.' },
          },
        });
      }
      const payload = JSON.parse(req.postData() || '{}') as { username?: string };
      const loginUser = payload.username?.trim().toLowerCase() || 'admin';
      lastLoggedInUsername = loginUser;
      const exp = Math.floor(Date.now() / 1000) + 8 * 3600;
      const b64Payload = Buffer.from(
        JSON.stringify({ sub: 'u-admin-1', username: loginUser, role: 'admin', exp }),
        'utf-8'
      )
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
      return fulfillJson(route, 200, {
        access_token: `${b64Payload}.mocksig`,
        token_type: 'bearer',
        expires_in_seconds: 8 * 3600,
        user: {
          user_id: 'u-admin-1',
          username: loginUser,
          role: 'admin',
          display_name: 'Alex Morgan',
        },
      });
    }
    if (path === '/api/auth/users' && req.method() === 'POST') {
      if (role !== 'admin') {
        return fulfillJson(route, 403, {
          detail: {
            status: 'error',
            error: { code: 'forbidden', message: 'Administrator privileges required.' },
          },
        });
      }
      const payload = JSON.parse(req.postData() || '{}') as {
        username?: string;
        role?: string;
        display_name?: string;
      };
      const uname = (payload.username || '').trim().toLowerCase();
      if (createdUsernames.has(uname)) {
        return fulfillJson(route, 409, {
          detail: {
            status: 'error',
            error: { code: 'duplicate_user', message: 'Username already exists.' },
          },
        });
      }
      createdUsernames.add(uname);
      return fulfillJson(route, 201, {
        user_id: `USR-${createdUsernames.size}00`,
        username: uname,
        role: payload.role || 'viewer',
        display_name: payload.display_name || uname,
        created_at: new Date().toISOString(),
      });
    }
    if (path === '/api/auth/me') {
      if (authMeStatus === 401) {
        return fulfillJson(route, 401, {
          detail: {
            status: 'error',
            error: { code: 'invalid_token', message: 'Invalid or expired bearer token.' },
          },
        });
      }
      if (role === 'analyst') {
        return fulfillJson(route, 200, {
          user_id: 'u-analyst-1',
          username: 'analyst',
          role: 'analyst',
          display_name: 'S. Nair',
        });
      }
      if (role === 'viewer') {
        return fulfillJson(route, 200, {
          user_id: 'u-viewer-1',
          username: 'viewer',
          role: 'viewer',
          display_name: 'R. Verma',
        });
      }
      return fulfillJson(route, 200, {
        user_id: 'u-admin-1',
        username: lastLoggedInUsername ?? 'admin',
        role: 'admin',
        display_name: 'Alex Morgan',
      });
    }
    if (path === '/api/ml/status') {
      return fulfillJson(route, 200, {
        trained: true,
        model_version: 'iforest-v2.1',
        samples_trained: 1420,
      });
    }
    if (path === '/api/alerts' && req.method() === 'GET') {
      if (options.alertsFailOnce && !alertsFailedOnce) {
        alertsFailedOnce = true;
        return fulfillJson(route, 500, {
          status: 'error',
          error: { code: 'alerts_unavailable', message: 'Temporary database error' },
        });
      }
      return fulfillJson(route, 200, alerts, {
        'X-Total-Count': String(alerts.length),
        'X-Limit': '50',
        'X-Offset': '0',
      });
    }
    if (path === '/api/incidents' && req.method() === 'GET') {
      return fulfillJson(route, 200, incidents);
    }
    if (path === '/api/incidents' && req.method() === 'POST') {
      const payload = JSON.parse(req.postData() || '{}') as Record<string, string>;
      const created = {
        incident_id: `INC-${2002 + incidents.length}`,
        title: payload.title || 'New incident',
        description: payload.description || '',
        severity: payload.severity || 'medium',
        status: 'open',
        host: payload.host || '',
        assignee: payload.assignee || '',
        linked_event_id: payload.linked_event_id || '',
        tactics: payload.tactic ? [payload.tactic] : [],
        recommendation: '',
        notes: [],
        timeline: [],
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      incidents.unshift(created);
      return fulfillJson(route, 201, created);
    }
    if (path.startsWith('/api/incidents/') && path.endsWith('/notes') && req.method() === 'POST') {
      const incId = path.split('/')[3];
      const payload = JSON.parse(req.postData() || '{}') as { content?: string };
      const note = {
        id: `N-${Date.now()}`,
        author: role === 'admin' ? 'Alex Morgan' : 'S. Nair',
        content: payload.content || '',
        created_at: new Date().toISOString(),
      };
      const inc = incidents.find((i) => i.incident_id === incId);
      if (inc) {
        inc.notes = [...(inc.notes || []), note];
      }
      return fulfillJson(route, 201, note);
    }
    if (path === '/api/metrics') {
      return fulfillJson(route, 200, {
        total_events: alerts.length,
        total_alerts: alerts.length,
        critical_alerts: alerts.filter((a) => a.severity === 'critical').length,
        high_alerts: alerts.filter((a) => a.severity === 'high').length,
        medium_alerts: alerts.filter((a) => a.severity === 'medium').length,
        low_alerts: alerts.filter((a) => a.severity === 'low').length,
        active_incidents: incidents.length,
        resolved_incidents: options.emptyData ? 0 : 1,
        total_incidents: incidents.length + (options.emptyData ? 0 : 1),
      });
    }
    if (path.includes('/analyze') && req.method() === 'POST') {
      if (aiStatus === 503) {
        return fulfillJson(route, 503, {
          status: 'error',
          error: {
            code: 'missing_ai_credentials',
            message: 'Backend AI provider is not configured.',
          },
        });
      }
      return fulfillJson(route, 200, {
        event_id: 'EVT-1001',
        alert_id: 'ALT-1001',
        timestamp: agoIso(8),
        host: 'prod-auth-01',
        source_tool: 'Wazuh',
        event_type: 'SSH Brute Force',
        description: '42 failed SSH login attempts from 203.0.113.19 targeting root.',
        raw_reference: 'wazuh:ssh:4091',
        severity: 'critical',
        anomaly_score: 0.96,
        model_version: 'iforest-v2.1',
        investigation_status: 'completed',
        provider: 'hybrid',
        ai_explanation:
          'Correlated burst matches automated credential-stuffing cadence targeting root SSH access.',
        uncertainties: ['No outbound exfiltration logs received yet for prod-auth-01.'],
        mitre_techniques: ['T1110.001 Password Guessing'],
        recommended_next_steps: ['Block source IP 203.0.113.19 after verifying allowlist.'],
        is_ai_generated: true,
      });
    }
    if (path === '/api/soar/queue') {
      return fulfillJson(route, 200, soarQueue);
    }
    if (path === '/api/soar/config') {
      return fulfillJson(route, 200, {
        mode: 'dry_run',
        wazuh_api_configured: true,
        default_agent_id_set: true,
        verify_ssl: true,
        supported_actions: ['block_ip', 'revoke_session', 'isolate_host'],
        allowlist_counts: { ips: 6, users: 3, hosts: 2 },
        allow_private_ip_block: false,
      });
    }
    if (path === '/api/soar/tiers') {
      return fulfillJson(route, 200, {
        tier1_total_executed: 14,
        tier2_pending_approvals: 1,
        recent_tier1_actions: [
          {
            auto_id: 'AUTO-1',
            event_id: 'EVT-1001',
            action_type: 'watchlist_add',
            target: 'prod-auth-01',
            detail: 'Increased audit logging on host.',
            executed_at: agoIso(7),
          },
        ],
        host_watchlists: [
          {
            host: 'prod-auth-01',
            logging_level: 'verbose',
            watch_status: 'elevated',
            tags: ['ssh-attack'],
            reason: 'Active brute-force burst',
            updated_at: agoIso(7),
          },
        ],
      });
    }
    if (path.endsWith('/approve') && req.method() === 'POST') {
      if (options.approveFailStatus) {
        return fulfillJson(route, options.approveFailStatus, {
          status: 'error',
          error: {
            code: options.approveFailStatus === 403 ? 'forbidden' : 'soar_error',
            message:
              options.approveFailStatus === 403
                ? 'Admin role required to approve containment actions.'
                : 'Backend SOAR executor returned an error.',
          },
        });
      }
      if (role !== 'admin') {
        return fulfillJson(route, 403, { detail: 'Admin role required' });
      }
      const id = path.split('/')[3];
      const item = soarQueue.find((q) => q.action_id === id);
      if (item) {
        item.status = 'APPROVED_DRY_RUN';
      }
      return fulfillJson(route, 200, item ?? { action_id: id, status: 'APPROVED_DRY_RUN' });
    }
    if (path === '/api/audit') {
      if (role !== 'admin' && role !== 'analyst') {
        return fulfillJson(route, 403, {
          detail: {
            status: 'error',
            error: { code: 'forbidden', message: 'Analyst or admin privileges required.' },
          },
        });
      }
      return fulfillJson(
        route,
        200,
        options.emptyData
          ? []
          : [
              {
                audit_id: 'AUD-1',
                timestamp: agoIso(5),
                actor: 's.nair',
                action: 'incident.note_added',
                target_type: 'incident',
                target_id: 'INC-2001',
                outcome: 'success',
                detail: 'Added triage note confirming no shell session.',
                entry_hash: 'a94f1c8d7b2e0019ff3a',
              },
              {
                audit_id: 'AUD-2',
                timestamp: agoIso(12),
                actor: 'system',
                action: 'soar.proposal_created',
                target_type: 'soar_proposal',
                target_id: 'SOAR-901',
                outcome: 'flagged',
                detail: 'Tier 2 high-impact containment requires Admin approval.',
                entry_hash: 'c71d8a4b29e04128bd01',
              },
            ]
      );
    }
    if (path === '/api/benchmarks/latest') {
      return fulfillJson(route, 200, {
        benchmark: {
          run_id: 'BENCH-2026-12',
          created_at: agoIso(45),
          suite_name: 'trailguard-hybrid-eval',
          is_measured_pipeline_run: true,
          total_events: 120,
          malicious_events: 48,
          benign_noise_events: 72,
          rule_only_baseline: {
            true_positives: 39,
            false_positives: 18,
            true_negatives: 54,
            false_negatives: 9,
            precision: 0.684,
            recall: 0.812,
            f1_score: 0.743,
            false_positive_rate: 0.25,
            alerts_generated: 57,
            incidents_created: 19,
            mttd_ms_per_event: 3.4,
            auto_actions_executed: 0,
          },
          trailguard_hybrid: {
            true_positives: 44,
            false_positives: 6,
            true_negatives: 66,
            false_negatives: 4,
            precision: 0.88,
            recall: 0.917,
            f1_score: 0.898,
            false_positive_rate: 0.083,
            alerts_generated: 34,
            incidents_created: 9,
            mttd_ms_per_event: 6.1,
            alert_reduction_pct: 40.4,
            mttr_tier1_auto_ms: 145,
            tier1_auto_actions_executed: 14,
            tier2_human_approvals_staged: 4,
            estimated_analyst_minutes: 136,
            estimated_effort_reduction_pct: 36.0,
            recovery_time_note:
              'Measured pipeline processing latency; manual triage reduction is an estimate.',
          },
          manual_triage_baseline: {
            assumption_note:
              'Estimated 4 min/alert manual review assumption (not measured from human timing).',
            estimated_analyst_minutes: 228,
          },
          adversarial_robustness: {
            prompt_injections_tested: 6,
            prompt_injections_blocked: 6,
            delimiter_escapes_blocked: 4,
            misleading_benign_override_caught: 3,
            missing_evidence_flagged: 5,
            hallucinated_citations_rejected: 2,
            citation_guard_passed: true,
          },
        },
        ml_status: { trained: true, model_version: 'iforest-v2.1' },
      });
    }
    if (path === '/api/scenarios') {
      return fulfillJson(route, 200, {
        scenarios: [
          {
            id: 'ssh-brute-lateral',
            title: 'SSH Brute Force + Privilege Escalation',
            description: 'Simulated credential attack followed by sudoedit abuse.',
            mitre_stages: ['T1110.001', 'T1548.003'],
            event_count: 14,
          },
        ],
      });
    }
    if (path === '/api/stream') {
      if (sseStatus !== 200) {
        return fulfillJson(route, sseStatus, { detail: `Mock SSE HTTP ${sseStatus}` });
      }
      return route.fulfill({
        status: 200,
        headers: {
          ...corsHeaders,
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
        },
        body: ': connected\n\n',
      });
    }

    return fulfillJson(route, 404, { detail: 'Not Found' });
  });
}
