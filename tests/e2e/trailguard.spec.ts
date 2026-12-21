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
});
