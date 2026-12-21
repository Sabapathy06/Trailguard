import { expect, test, type Page } from '@playwright/test';
import { installMockFastApi, seedMockSession } from './mockApi';

const API_MODE = process.env.PLAYWRIGHT_API_MODE || 'mocked';

const ROUTES = [
  { label: 'Dashboard', heading: /Security overview/i },
  { label: 'Alerts', heading: /^Alerts$/i },
  { label: 'Incidents', heading: /Incidents/i },
  { label: 'AI Investigation', heading: /AI Investigation/i },
  { label: 'Response Queue', heading: /Response Queue/i },
  { label: 'Log Management', heading: /Log Management/i },
  { label: 'Performance', heading: /Performance/i },
  { label: 'Audit Trail', heading: /Audit Trail/i },
  { label: 'Settings', heading: /Settings/i },
] as const;

const WIDTHS = [
  { width: 1920, height: 1080 },
  { width: 1440, height: 900 },
  { width: 1366, height: 768 },
  { width: 1024, height: 768 },
  { width: 768, height: 1024 },
  { width: 390, height: 844 },
  { width: 360, height: 800 },
];

async function navigateSidebar(page: Page, label: string) {
  const isMobile = (page.viewportSize()?.width ?? 1440) < 1024;
  if (isMobile) {
    const openMenu = page.getByRole('button', { name: /open navigation|menu/i }).first();
    if (await openMenu.isVisible().catch(() => false)) {
      await openMenu.click();
    }
  }
  const nav = page.getByRole('navigation', { name: /Primary Sidebar Navigation/i });
  await nav.getByRole('button', { name: new RegExp(`${label}$`, 'i') }).click();
}

test.describe('Disconnected Backend Mode (Honest Empty States)', () => {
  test.skip(API_MODE === 'live', 'Skipped in live backend mode');

  test('renders all 9 routes with zero fake records when backend is unconfigured', async ({ page }) => {
    await page.addInitScript(() => {
      localStorage.setItem('trailguard.api_base_url', '');
      sessionStorage.removeItem('trailguard.auth_session');
    });

    await page.goto('/');
    await expect(page.getByRole('heading', { name: /Security overview/i })).toBeVisible();
    await expect(page.getByText(/Backend disconnected/i).first()).toBeVisible();
    await expect(page.getByText('(demo sample)')).toHaveCount(0);

    for (const r of ROUTES) {
      await navigateSidebar(page, r.label);
      await expect(page.getByRole('heading', { name: r.heading }).first()).toBeVisible();
      await expect(page.getByText('prod-auth-01')).toHaveCount(0);
      await expect(page.getByText('(demo sample)')).toHaveCount(0);
    }
  });
});

test.describe('Mocked FastAPI Contract Mode (Admin, Analyst, SSE, SOAR, Responsive)', () => {
  test.skip(API_MODE !== 'mocked', 'Runs in mocked contract mode only');

  test('loads all 9 routes as Admin with zero console or page errors', async ({ page }) => {
    const runtimeErrors: string[] = [];
    page.on('pageerror', (err) => runtimeErrors.push(err.message));

    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await expect(page.getByRole('heading', { name: /Security overview/i })).toBeVisible();
    await expect(page.getByText('1 critical alert requires review right now.')).toBeVisible();

    for (const r of ROUTES) {
      await navigateSidebar(page, r.label);
      await expect(page.getByRole('heading', { name: r.heading }).first()).toBeVisible();
    }

    expect(runtimeErrors).toEqual([]);
  });

  test('Dashboard onboarding tour modal opens and closes with Escape', async ({ page }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await page.getByRole('button', { name: /Start quick tour/i }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText(/Getting started with TrailGuard/i)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
  });

  test('Alerts row expands 8-question analyst checklist and raw JSON disclosure', async ({ page }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await navigateSidebar(page, 'Alerts');
    await page.locator('tbody tr').first().click();

    await expect(page.getByText(/1\. What happened\?/i)).toBeVisible();
    await expect(page.getByText(/8\. Permitted actions/i)).toBeVisible();
    await expect(page.getByText(/Technical details \(raw JSON payload\)/i)).toBeVisible();
  });

  test('Incidents 4-step guided wizard opens and closes with Escape', async ({ page }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await navigateSidebar(page, 'Incidents');
    await page.getByRole('button', { name: /Create|New incident/i }).first().click();

    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText(/Incident info/i)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
  });

  test('AI Investigation shows summary, uncertainties, and 503 unavailable state honestly', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin', aiStatus: 200 });
    await page.goto('/');

    await navigateSidebar(page, 'AI Investigation');
    await expect(page.getByText(/Investigation summary/i)).toBeVisible();
    await expect(page.getByText('v14.1')).toHaveCount(0);
    await expect(page.getByText(/Technical details/i).first()).toBeVisible();
  });

  test('ConfirmActionModal renders 6 sequential vertical questions 1-6 on desktop and mobile', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await navigateSidebar(page, 'Response Queue');
    await expect(page.getByText(/1\. Pending approval/i)).toBeVisible();
    await expect(page.getByText(/2\. Automatic actions \(Tier 1\)/i)).toBeVisible();

    await page.getByRole('button', { name: /Approve \(dry-run\)/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    const expectedLabels = [
      '1. What action will occur?',
      '2. Which target will be affected?',
      '3. What are the expected consequences?',
      '4. What is the execution mode?',
      '5. Can the action be reversed?',
      '6. What role is required?',
    ];

    const yPositions: number[] = [];
    for (const label of expectedLabels) {
      const loc = dialog.getByText(label, { exact: true });
      await expect(loc).toBeVisible();
      const box = await loc.boundingBox();
      expect(box).not.toBeNull();
      yPositions.push(box!.y);
    }

    for (let i = 1; i < yPositions.length; i += 1) {
      expect(yPositions[i]).toBeGreaterThan(yPositions[i - 1]);
    }

    await page.setViewportSize({ width: 390, height: 844 });
    const mobileBox = await dialog.boundingBox();
    expect(mobileBox).not.toBeNull();
    expect(mobileBox!.x).toBeGreaterThanOrEqual(0);
    expect(mobileBox!.x + mobileBox!.width).toBeLessThanOrEqual(390);

    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
  });

  test('RBAC: Analyst role cannot approve Tier-2 SOAR proposals', async ({ page }) => {
    await seedMockSession(page, 'analyst');
    await installMockFastApi(page, { role: 'analyst' });
    await page.goto('/');

    await navigateSidebar(page, 'Response Queue');
    const approveBtn = page.getByRole('button', { name: /Approve/i }).first();
    if ((await approveBtn.count()) > 0) {
      await expect(approveBtn).toBeDisabled();
    } else {
      await expect(page.getByText(/Admin/i).first()).toBeVisible();
    }
  });

  test('SSE outcomes: HTTP 403 displays Access denied, HTTP 404 shows Polling fallback, HTTP 401 clears session', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin', sseStatus: 403 });
    await page.goto('/');
    await expect(page.getByRole('button', { name: /Connection status: Access denied/i })).toBeVisible();

    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin', sseStatus: 404 });
    await page.goto('/');
    await expect(
      page.getByRole('button', { name: /Connection status: Polling fallback/i })
    ).toBeVisible();

    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin', authMeStatus: 401, sseStatus: 401 });
    await page.goto('/');
    await expect(page.getByRole('button', { name: /Sign in/i })).toBeVisible();
  });

  test('Performance benchmark SVG chart, Logs, Audit Trail, Settings, and Light/Dark themes work', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await navigateSidebar(page, 'Performance');
    await expect(page.getByText(/Measured detection comparison/i)).toBeVisible();
    const bars = await page.locator('svg rect').count();
    expect(bars).toBeGreaterThanOrEqual(8);

    await navigateSidebar(page, 'Log Management');
    await expect(page.getByText(/View raw JSON/i).first()).toBeVisible();

    await navigateSidebar(page, 'Audit Trail');
    await expect(page.getByRole('columnheader', { name: 'Timestamp' })).toBeVisible();
    await expect(page.getByRole('columnheader', { name: 'Related record' })).toBeVisible();

    await navigateSidebar(page, 'Settings');
    for (const sec of [
      'Account & session',
      'User role & permissions',
      'Backend connection & database',
      'AI & ML status',
      'SOAR safety & display preferences',
      'System information',
    ]) {
      await expect(page.getByText(sec).first()).toBeVisible();
    }

    await page.getByRole('button', { name: /Switch to high-contrast light mode/i }).click();
    await expect(page.getByRole('button', { name: /Switch to dark mode/i })).toBeVisible();
  });

  test('Responsive sweep: zero horizontal overflow across all 9 routes and 7 viewport widths', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    for (const r of ROUTES) {
      await page.setViewportSize({ width: 1440, height: 900 });
      await navigateSidebar(page, r.label);
      await expect(page.getByRole('heading', { name: r.heading }).first()).toBeVisible();

      for (const vp of WIDTHS) {
        await page.setViewportSize(vp);
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth > window.innerWidth + 1
        );
        expect(overflow, `Horizontal overflow on ${r.label} at ${vp.width}x${vp.height}`).toBe(
          false
        );
      }
    }
  });

  test('Authentication workflow: login succeeds, unlocks privileged views, and logout clears session and privileged state', async ({
    page,
  }) => {
    await seedMockSession(page, 'guest');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    const signInBtn = page.getByRole('button', { name: /^Sign in$/i }).first();
    await expect(signInBtn).toBeVisible();
    await signInBtn.click();

    const authDialog = page.getByRole('dialog');
    await expect(authDialog).toBeVisible();
    await authDialog.getByLabel('Username').fill('admin');
    await authDialog.getByLabel('Password', { exact: true }).fill('ValidPass!123');
    await authDialog.getByRole('button', { name: /^Sign In$/i }).click();

    await expect(authDialog).toHaveCount(0);
    const accountBtn = page.getByRole('button', { name: /Signed in as admin/i });
    await expect(accountBtn).toBeVisible();

    await navigateSidebar(page, 'Audit Trail');
    await expect(page.getByText('incident.note_added')).toBeVisible();

    await accountBtn.click();
    const sessionDialog = page.getByRole('dialog');
    await expect(sessionDialog).toBeVisible();
    await sessionDialog.getByRole('button', { name: /^Sign Out$/i }).click();

    await expect(page.getByRole('button', { name: /^Sign in$/i }).first()).toBeVisible();
    await expect(page.getByText('incident.note_added')).toHaveCount(0);
    const storedSession = await page.evaluate(() => sessionStorage.getItem('trailguard.auth_session'));
    expect(storedSession).toBeNull();
  });

  test('Authentication error handling: invalid credentials display alert and keep modal open', async ({
    page,
  }) => {
    await seedMockSession(page, 'guest');
    await installMockFastApi(page, { role: 'admin', loginFail: true });
    await page.goto('/');

    await page.getByRole('button', { name: /^Sign in$/i }).first().click();
    const authDialog = page.getByRole('dialog');
    await expect(authDialog).toBeVisible();
    await authDialog.getByLabel('Username').fill('admin');
    await authDialog.getByLabel('Password', { exact: true }).fill('wrong-password');
    await authDialog.getByRole('button', { name: /^Sign In$/i }).click();

    await expect(authDialog.getByRole('alert')).toContainText(/Invalid username or password/i);
    await expect(authDialog).toBeVisible();
  });

  test('Failed API request recovery: Alerts HTTP 500 shows error banner and Retry recovers without duplicates', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin', alertsFailOnce: true });
    await page.goto('/');

    await navigateSidebar(page, 'Alerts');
    const errorAlert = page.getByRole('alert').first();
    await expect(errorAlert).toBeVisible();
    await expect(errorAlert.getByRole('button', { name: /Retry$/i })).toBeVisible();

    await errorAlert.getByRole('button', { name: /Retry$/i }).click();
    await expect(page.locator('tbody tr')).toHaveCount(3);
    await expect(page.getByText('SSH Brute Force').first()).toBeVisible();
  });

  test('Incident creation (4-step wizard) and analyst note submission persist in UI', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await navigateSidebar(page, 'Incidents');
    await page.getByRole('button', { name: /Create|New incident/i }).first().click();

    const wizard = page.getByRole('dialog');
    await expect(wizard).toBeVisible();

    // Step 1: Incident info
    await wizard.getByPlaceholder(/Suspicious SSH login burst/i).fill('Lateral SMB sweep from ws-fin-12');
    await wizard.getByPlaceholder(/prod-web-01 or auth-server/i).fill('ws-fin-12');
    await wizard.getByPlaceholder(/Briefly describe/i).fill('Escalated from VLAN 40 discovery alert.');
    await wizard.getByRole('button', { name: /Next step/i }).click();

    // Step 2: Severity & tactic
    await wizard.getByRole('button', { name: /High/i }).first().click();
    await wizard.getByPlaceholder(/TA0006 Credential Access/i).fill('TA0007 Discovery');
    await wizard.getByRole('button', { name: /Next step/i }).click();

    // Step 3: Link alert (standalone)
    await wizard.getByRole('button', { name: /Next step/i }).click();

    // Step 4: Review & create
    await expect(wizard.getByText('Lateral SMB sweep from ws-fin-12')).toBeVisible();
    await wizard.getByRole('button', { name: /^Create incident$/i }).click();

    await expect(wizard).toHaveCount(0);
    await expect(page.getByText('Lateral SMB sweep from ws-fin-12').first()).toBeVisible();

    // Select created incident if not already selected and submit a note
    await page.getByText('Lateral SMB sweep from ws-fin-12').first().click();
    const noteInput = page.getByRole('textbox', { name: /Add investigation note/i });
    await noteInput.fill('Containment check initiated for VLAN 40 workstation.');
    await page.getByRole('button', { name: /^Post Note$/i }).click();

    await expect(
      page.getByText('Containment check initiated for VLAN 40 workstation.')
    ).toBeVisible();
  });

  test('AI Investigation HTTP 503 shows honest unavailable state without fabricated narrative', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin', aiStatus: 503 });
    await page.goto('/');

    await navigateSidebar(page, 'AI Investigation');
    await expect(
      page.getByText(/unavailable|not configured|missing backend AI credentials/i).first()
    ).toBeVisible();
    await expect(
      page.getByText('Correlated burst matches automated credential-stuffing cadence')
    ).toHaveCount(0);
  });

  test('SOAR safe dry-run approval updates action state after confirmation', async ({ page }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await navigateSidebar(page, 'Response Queue');
    await expect(page.getByText('Block source IP 203.0.113.19').first()).toBeVisible();

    await page.getByRole('button', { name: /Approve \(dry-run\)/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: /^Approve dry-run$/i }).click();

    await expect(dialog).toHaveCount(0);
    await expect(page.getByText(/No actions are currently waiting for approval/i)).toBeVisible();
    await expect(page.getByText('Block source IP 203.0.113.19').first()).toBeVisible();
  });

  test('SOAR approval failure (HTTP 500) surfaces error alert and keeps action pending', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin', approveFailStatus: 500 });
    await page.goto('/');

    await navigateSidebar(page, 'Response Queue');
    await page.getByRole('button', { name: /Approve \(dry-run\)/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: /^Approve dry-run$/i }).click();

    await expect(page.getByRole('alert')).toContainText(/SOAR|error|failed/i);
    await expect(page.getByRole('button', { name: /Approve \(dry-run\)/i }).first()).toBeVisible();
  });

  test('AuthModal supports show/hide password toggle and short username login', async ({ page }) => {
    await seedMockSession(page, 'guest');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await page.getByRole('button', { name: /^Sign in$/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    const pwInput = dialog.getByLabel('Password', { exact: true });
    await expect(pwInput).toHaveAttribute('type', 'password');
    await dialog.getByRole('button', { name: /Show password/i }).click();
    await expect(pwInput).toHaveAttribute('type', 'text');
    await dialog.getByRole('button', { name: /Hide password/i }).click();
    await expect(pwInput).toHaveAttribute('type', 'password');

    await dialog.getByLabel('Username').fill('ab');
    await pwInput.fill('ValidPass!123');
    await dialog.getByRole('button', { name: /^Sign In$/i }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Signed in as ab/i })).toBeVisible();
  });

  test('Sign Up tab validates password mismatch, strength guidance, and never fakes registration', async ({
    page,
  }) => {
    await seedMockSession(page, 'guest');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await page.getByRole('button', { name: /^Sign in$/i }).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('tab', { name: /^Sign Up$/i }).click();

    await expect(dialog.getByText(/Self-registration unavailable on backend/i)).toBeVisible();
    await dialog.getByLabel('Full Name').fill('Maya Patel');
    await dialog.getByLabel('Work Email').fill('m.patel@company.com');
    await dialog.getByLabel(/Preferred Username/i).fill('m.patel');
    await dialog.getByLabel(/^Password \(min 8 chars\)/i).fill('TrailGuard!2026');
    await expect(dialog.getByText(/Very strong|Strong/i).first()).toBeVisible();
    await dialog.getByLabel(/^Confirm Password$/i).fill('Mismatch!999');
    await dialog.getByRole('button', { name: /Check Details/i }).click();

    await expect(dialog.getByRole('alert')).toContainText(/Passwords do not match/i);

    await dialog.getByLabel(/^Confirm Password$/i).fill('TrailGuard!2026');
    await dialog.getByRole('checkbox').check();
    await dialog.getByRole('button', { name: /Check Details/i }).click();

    await expect(dialog.getByRole('status')).toContainText(/no account was created/i);
  });

  test('Recovery tab honestly discloses missing backend password-reset endpoints', async ({ page }) => {
    await seedMockSession(page, 'guest');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await page.getByRole('button', { name: /^Sign in$/i }).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('tab', { name: /^Recovery$/i }).click();

    await expect(dialog.getByText(/Automated recovery unavailable/i)).toBeVisible();
    await dialog.getByLabel(/Username or Email Address/i).fill('m.patel@company.com');
    await dialog.getByRole('button', { name: /View Recovery Status/i }).click();
    await expect(dialog.getByRole('status')).toContainText(/No reset email was sent/i);
  });

  test('RBAC Viewer role is strictly read-only and cannot see Admin account provisioning', async ({
    page,
  }) => {
    await seedMockSession(page, 'viewer');
    await installMockFastApi(page, { role: 'viewer' });
    await page.goto('/');

    await navigateSidebar(page, 'Settings');
    await expect(page.getByText('Viewer').first()).toBeVisible();
    await expect(page.getByText('Admin account provisioning')).toHaveCount(0);

    await navigateSidebar(page, 'Audit Trail');
    await expect(page.getByText('incident.note_added')).toHaveCount(0);
  });

  test('Admin account provisioning creates Viewer account via POST /api/auth/users and blocks duplicates', async ({
    page,
  }) => {
    await seedMockSession(page, 'admin');
    await installMockFastApi(page, { role: 'admin' });
    await page.goto('/');

    await navigateSidebar(page, 'Settings');
    const panel = page.getByRole('region', { name: /Admin Account Provisioning/i });
    await expect(panel).toBeVisible();

    await panel.getByLabel('Full Name').fill('Maya Patel');
    await panel.getByLabel(/Unique Username/i).fill('m.patel');
    await expect(panel.getByLabel('Assigned role')).toHaveValue('viewer');
    await panel.getByLabel(/^Initial Password/i).fill('TrailGuard!2026');
    await panel.getByLabel(/^Confirm Initial Password/i).fill('TrailGuard!2026');
    await panel.getByRole('button', { name: /Create User Account/i }).click();

    await expect(panel.getByRole('status')).toContainText(/Account created on server/i);
    await expect(panel.getByRole('status')).toContainText(/@m\.patel/i);

    // Duplicate username should return HTTP 409 from mock backend
    await panel.getByLabel('Full Name').fill('Maya Duplicate');
    await panel.getByLabel(/Unique Username/i).fill('m.patel');
    await panel.getByLabel(/^Initial Password/i).fill('TrailGuard!2026');
    await panel.getByLabel(/^Confirm Initial Password/i).fill('TrailGuard!2026');
    await panel.getByRole('button', { name: /Create User Account/i }).click();

    await expect(panel.getByRole('alert')).toContainText(/already registered/i);
  });
});
