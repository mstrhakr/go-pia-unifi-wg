import { test, expect } from '@playwright/test';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close((err) => (err ? reject(err) : resolve(addr.port)));
    });
    srv.on('error', reject);
  });
}

async function waitForHealth(baseURL) {
  for (let i = 0; i < 60; i += 1) {
    try {
      const res = await fetch(`${baseURL}/healthz`);
      if (res.ok) return;
    } catch {
      // retry until ready
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${baseURL}/healthz`);
}

async function startSetupServer(configFile) {
  const port = await getFreePort();
  const baseURL = `http://127.0.0.1:${port}`;
  const proc = spawn('go', ['run', './cmd/server'], {
    env: {
      ...process.env,
      APP_ADDR: `127.0.0.1:${port}`,
      DEMO_SETUP: 'true',
      CONFIG_FILE: configFile,
    },
    stdio: 'pipe',
  });
  let output = '';
  proc.stdout.on('data', (chunk) => { output += chunk.toString(); });
  proc.stderr.on('data', (chunk) => { output += chunk.toString(); });
  try {
    await waitForHealth(baseURL);
  } catch (err) {
    proc.kill('SIGTERM');
    throw new Error(`${err.message}\n${output}`);
  }
  return {
    baseURL,
    stop: async () => {
      if (proc.exitCode === null) {
        proc.kill('SIGTERM');
        await new Promise((resolve) => proc.once('exit', resolve));
      }
    },
  };
}

test('setup wizard completes full htmx flow, redacts exports, persists 0600, and locks itself', async ({ page }) => {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'pia-unifi-setup-'));
  const configFile = path.join(tempDir, 'config.json');
  const srv = await startSetupServer(configFile);
  const secretKey = 'e2e-unifi-secret-key';
  const secretPass = 'e2e-pia-secret-pass';
  const secretNotify = 'https://ntfy.example/e2e-secret-topic';

  try {
    const hzBefore = await page.request.get(`${srv.baseURL}/healthz`);
    expect(await hzBefore.json()).toMatchObject({ status: 'ok', configured: false, tunnel_status: 'UNCONFIGURED' });

    await page.goto(srv.baseURL);
    await expect(page.getByRole('heading', { level: 2, name: /Step 1: Connect to UniFi/ })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

    // Step 1: Probe TLS cert, confirm fingerprint, verify API key.
    await page.getByLabel('UniFi URL').fill('https://192.168.1.1');
    await page.getByRole('button', { name: 'Probe TLS Certificate' }).click();
    await expect(page.locator('#probed-sha256')).toContainText('AA:BB:CC:DD');
    await page.getByLabel(/I confirm this SHA-256 fingerprint/).check();
    await page.getByLabel(/Local UniFi API Key/).fill(secretKey);
    await page.getByRole('button', { name: 'Verify UniFi Connection' }).click();

    // Step 2: Verify PIA credentials and filter/select region.
    await expect(page.getByRole('heading', { level: 2, name: /Step 2: Verify PIA Account/ })).toBeVisible();
    await page.getByLabel('PIA Username').fill('p1234567');
    await page.getByLabel('PIA Password').fill(secretPass);
    await page.getByRole('button', { name: 'Verify PIA & Load Regions' }).click();
    await expect(page.getByText('CA Toronto')).toBeVisible();
    await page.getByLabel(/CA Toronto/).check();
    await page.getByRole('button', { name: 'Continue to Step 3' }).click();

    // Step 3: Create a new WireGuard VPN client directly on UniFi, verify PBR reminder.
    await expect(page.getByRole('heading', { level: 2, name: /Step 3: Select VPN Client/ })).toBeVisible();
    await page.getByLabel('New VPN Client Name').fill('PIA Fresh (E2E)');
    await page.getByRole('button', { name: 'Create WireGuard Client' }).click();
    await expect(page.getByText(/Policy-Based Routes/).first()).toBeVisible();
    await expect(page.getByLabel(/Target UniFi WireGuard VPN Client/)).toHaveValue('PIA Fresh (E2E)');

    // Generate redacted export and verify secrets never appear in HTML.
    await page.getByLabel(/Webhook Notification URL/).fill(secretNotify);
    await page.getByRole('button', { name: 'Generate .env / Compose Export' }).click();
    await expect(page.locator('#export-env')).toContainText('PIA_PASSWORD=<your-pia-password>');
    await expect(page.locator('#export-env')).toContainText('UNIFI_API_KEY=<your-unifi-api-key>');
    await expect(page.locator('#export-env')).toContainText('NOTIFY_URL=<your-webhook-url>');
    const pageHTML = await page.content();
    expect(pageHTML).not.toContain(secretKey);
    expect(pageHTML).not.toContain(secretPass);
    expect(pageHTML).not.toContain(secretNotify);

    // Persist & activate -> redirects to live CONNECTED dashboard.
    await page.getByRole('button', { name: 'Save & Start Watchdog' }).click();
    await expect(page.locator('#status-panel').getByRole('status')).toHaveText('CONNECTED');
    expect(await (await page.request.get(`${srv.baseURL}/healthz`)).json()).toMatchObject({
      status: 'ok',
      configured: true,
      tunnel_status: 'CONNECTED',
    });

    // Verify saved config file exists with mode 0600 and uses the newly created client.
    const st = await stat(configFile);
    expect(st.mode & 0o777).toBe(0o600);
    const saved = JSON.parse(await readFile(configFile, 'utf8'));
    expect(saved.unifi_vpn_client).toBe('PIA Fresh (E2E)');
    expect(saved.pia_regions).toContain('ca_toronto');

    // Wizard endpoints are now locked (404).
    const locked = await page.request.post(`${srv.baseURL}/setup/unifi/probe`, {
      headers: { Origin: srv.baseURL, 'Sec-Fetch-Site': 'same-origin' },
      form: { unifi_url: 'https://192.168.1.1' },
    });
    expect(locked.status()).toBe(404);
  } finally {
    await srv.stop();
    await rm(tempDir, { recursive: true, force: true });
  }
});

test('setup wizard works without JavaScript and handles non-writable config dir', async ({ browser }) => {
  const missingDirFile = path.join(os.tmpdir(), `pia-unifi-missing-${Date.now()}-${Math.random().toString(16).slice(2)}`, 'config.json');
  const srv = await startSetupServer(missingDirFile);
  const context = await browser.newContext({ javaScriptEnabled: false, baseURL: srv.baseURL });

  try {
    const page = await context.newPage();
    await page.goto('/');
    await page.getByLabel('UniFi URL').fill('https://192.168.1.1');
    await page.getByRole('button', { name: 'Probe TLS Certificate' }).click();
    await page.getByLabel(/I confirm this SHA-256 fingerprint/).check();
    await page.getByLabel(/Local UniFi API Key/).fill('nojs-key');
    await page.getByRole('button', { name: 'Verify UniFi Connection' }).click();

    await page.getByLabel('PIA Username').fill('p9999999');
    await page.getByLabel('PIA Password').fill('nojs-pass');
    await page.getByRole('button', { name: 'Verify PIA & Load Regions' }).click();
    await page.getByRole('button', { name: 'Continue to Step 3' }).click();

    // Non-writable dir disables Persist, Export still works.
    await expect(page.getByRole('button', { name: 'Save & Start Watchdog' })).toBeDisabled();
    await page.getByRole('button', { name: 'Generate .env / Compose Export' }).click();
    await expect(page.locator('#export-compose')).toContainText('read_only: true');
    expect(await page.content()).not.toContain('nojs-pass');
  } finally {
    await context.close();
    await srv.stop();
  }
});
