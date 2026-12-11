async page => {
  const pageErrors = [];
  const consoleErrorsPostConnect = [];
  let connected = false;
  let currentStep = 'init';

  page.on('pageerror', err => pageErrors.push(String(err)));
  page.on('console', msg => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      if (connected && !txt.includes('favicon.ico') && !txt.includes('WebSocket')) {
        consoleErrorsPostConnect.push(txt);
      }
    }
  });

  try {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('http://localhost:3000', { waitUntil: 'networkidle' });

    // 1. Go to Settings & connect to live backend on 127.0.0.1:8001
    currentStep = '1-settings-connect';
    await page.getByRole('button', { name: /Settings/i }).first().click();
    await page.getByLabel('FastAPI Backend Base URL').fill('http://127.0.0.1:8001');
    await page.getByRole('button', { name: 'Apply & Probe Backend' }).click();
    await page.getByText(/Current state:\s*CONNECTED/i).waitFor({ timeout: 10000 });
    connected = true;

    // 2. Bootstrap Admin via AuthModal & check Sidebar reflects ADMIN profile
    currentStep = '2-bootstrap-admin-and-train-ml';
    await page.getByRole('button', { name: 'Setup Admin Account' }).click();
    await page.getByRole('dialog', { name: 'SOC Analyst Authentication' }).waitFor({ timeout: 5000 });
    await page.getByPlaceholder('Enter password').fill('TrailGuardAdmin!2026');
    await page.getByRole('button', { name: 'Create Admin & Sign In' }).click();
    await page.getByRole('button', { name: /admin \(admin\)/i }).waitFor({ timeout: 10000 });
    await page.getByText('SOC Lead Admin').first().waitFor({ timeout: 5000 });
    await page.getByText('ADMIN · Backend Live').first().waitFor({ timeout: 5000 });

    await page.getByRole('button', { name: 'Train IsolationForest Model' }).click();
    await page.getByText(/Trained iforest-soc-v1/i).waitFor({ timeout: 10000 });

    // 3. Simulation Lab -> inject exploit vector
    currentStep = '3-simulation-lab';
    await page.getByRole('button', { name: /Simulation lab/i }).first().click();
    await page.getByRole('button', { name: 'Launch Vector' }).first().click();
    await page.getByText(/Injected into Stream/i).waitFor({ timeout: 8000 });

    // 4. Threat Detection -> expand alert, stage isolation dry-run & assert DRY-RUN does not wrap
    currentStep = '4-threat-detection';
    await page.getByRole('button', { name: /Threat detection/i }).first().click();
    await page.getByText(/Sudo Heap Overflow Exploit Probe/i).first().waitFor({ timeout: 10000 });
    await page.getByText(/Sudo Heap Overflow Exploit Probe/i).first().click();
    const stageBtn = page.getByRole('button', { name: /Stage Isolation:/i }).first();
    await stageBtn.waitFor({ timeout: 5000 });
    const dryRunBadgeHeight = await stageBtn.evaluate(btn => {
      const spans = btn.querySelectorAll('span');
      const badge = spans[spans.length - 1];
      return badge ? badge.getBoundingClientRect().height : 999;
    });
    await stageBtn.click();
    await page.getByText(/Dry-run isolation proposal staged/i).waitFor({ timeout: 8000 });
    await page.screenshot({ path: '.playwright-cli/r2-alerts-live.png' });

    // 5. AI Investigation -> verify completed status, hybrid ML & rules pill, MITRE phase & triage
    currentStep = '5-ai-investigation';
    await page.getByRole('button', { name: 'Inspect Threat Dossier' }).first().click();
    await page.getByText(/iforest-soc-v1/i).first().waitFor({ timeout: 10000 });
    await page.getByText(/STATUS:\s*COMPLETED/i).first().waitFor({ timeout: 8000 });
    await page.getByText(/SYNTHESIS:\s*LOCAL HYBRID/i).first().waitFor({ timeout: 8000 });
    await page.getByText(/Event Analysis:\s*HYBRID ML & RULES/i).first().waitFor({ timeout: 8000 });
    await page.getByRole('button', { name: 'Confirm Threat & Triage' }).click();
    await page.getByText(/Alert marked triaged in FastAPI/i).waitFor({ timeout: 8000 });
    await page.screenshot({ path: '.playwright-cli/r2-ai-investigation.png' });

    // 6. Incidents -> create live incident & post note
    currentStep = '6-incidents';
    await page.getByRole('button', { name: /Incidents/i }).first().click();
    await page.getByRole('button', { name: 'Create Live Incident' }).click();
    await page.getByPlaceholder(/Suspicious SSH lateral hop/i).fill('Playwright E2E Lateral SSH Escalation');
    await page.getByRole('button', { name: 'Open Incident Dossier' }).click();
    await page.getByText(/Playwright E2E Lateral SSH Escalation/i).first().waitFor({ timeout: 10000 });
    await page.getByLabel('Add investigation note').fill('Confirmed E2E correlation note persisted to SQLite.');
    await page.getByRole('button', { name: 'Post Note' }).click();
    await page.getByText('Confirmed E2E correlation note persisted to SQLite.').first().waitFor({ timeout: 8000 });
    await page.screenshot({ path: '.playwright-cli/r2-incidents.png' });

    // 7. Response Queue -> Approve Dry-Run
    currentStep = '7-response-queue';
    await page.getByRole('button', { name: /Response queue/i }).first().click();
    await page.getByRole('button', { name: 'Approve (Dry-Run)' }).first().waitFor({ timeout: 8000 });
    await page.getByRole('button', { name: 'Approve (Dry-Run)' }).first().click();
    await page.getByText('APPROVED DRY-RUN').first().waitFor({ timeout: 8000 });
    await page.screenshot({ path: '.playwright-cli/r2-response-queue.png' });

    // 8. Audit Trail -> verify live persistent /api/audit
    currentStep = '8-audit-trail';
    await page.getByRole('button', { name: /Audit trail/i }).first().click();
    await page.getByText(/Live Persistent \/api\/audit Ledger/i).waitFor({ timeout: 8000 });
    await page.screenshot({ path: '.playwright-cli/r2-audit-trail.png' });

    // 9. Dashboard -> switch ranges (1h/24h/7d), test light mode toggle & verify desktop overflow
    currentStep = '9-dashboard-desktop-and-light-mode';
    await page.getByRole('button', { name: /Dashboard/i }).first().click();
    await page.getByRole('button', { name: '1h', exact: true }).click();
    await page.getByRole('button', { name: '24h', exact: true }).click();
    await page.getByRole('button', { name: '7d', exact: true }).click();
    await page.waitForTimeout(300);
    const desktopOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    await page.screenshot({ path: '.playwright-cli/r2-dashboard-desktop.png' });

    await page.getByRole('button', { name: 'Switch to high-contrast light mode' }).click();
    await page.waitForTimeout(200);
    const isDarkClassAfterLight = await page.evaluate(() => document.documentElement.classList.contains('dark'));
    await page.getByRole('button', { name: 'Switch to dark SOC mode' }).click();

    // 10. Mobile viewport check
    currentStep = '10-mobile-viewport';
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(300);
    const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    await page.screenshot({ path: '.playwright-cli/r2-mobile.png' });

    return JSON.stringify({
      ok: true,
      dryRunBadgeHeight,
      desktopOverflow,
      mobileOverflow,
      lightModeWorked: !isDarkClassAfterLight,
      pageErrors,
      consoleErrorsPostConnect,
    });
  } catch (err) {
    return JSON.stringify({
      ok: false,
      failedAt: currentStep,
      error: String(err),
      pageErrors,
      consoleErrorsPostConnect,
    });
  }
}
