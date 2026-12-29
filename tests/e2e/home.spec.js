import { test, expect } from '@playwright/test';

test('landing page has its title, tunnel status, and health link', async ({ page }) => {
  const response = await page.goto('/');

  expect(response.status()).toBe(200);
  await expect(page).toHaveTitle('PIA-to-UniFi WireGuard Watchdog');
  await expect(page.getByRole('heading', { level: 1, name: 'PIA-to-UniFi WireGuard' })).toBeVisible();
  await expect(page.getByText('PIA WireGuard (Demo)', { exact: true })).toBeVisible();
  await expect(page.getByRole('status')).toHaveText('CONNECTED');
  await expect(page.getByRole('link', { name: 'Service health' })).toHaveAttribute('href', '/healthz');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test('rotate button and health link work with keyboard navigation', async ({ page }) => {
  await page.goto('/');

  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Rotate Now' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link', { name: 'Service health' })).toBeFocused();
  await Promise.all([
    page.waitForURL('**/healthz'),
    page.keyboard.press('Enter'),
  ]);

  await expect(page.locator('body')).toContainText('"status":"ok"');
  await expect(page.locator('body')).toContainText('"tunnel_status":"CONNECTED"');
});

test('htmx rotates the tunnel without navigating or contacting a CDN', async ({ page }) => {
  const external = [];
  const errors = [];
  page.on('request', request => {
    if (new URL(request.url()).hostname !== '127.0.0.1') external.push(request.url());
  });
  page.on('pageerror', error => errors.push(error.message));

  await page.goto('/');
  await expect.poll(() => page.evaluate(() => window.htmx?.config.allowEval)).toBe(false);
  const documentHandle = await page.evaluateHandle(() => window.document);
  const beforeServer = (await page.locator('#current-server').textContent())?.trim();

  await page.getByRole('button', { name: 'Rotate Now' }).click();
  await expect(page.locator('#current-server')).not.toHaveText(beforeServer ?? '');
  await expect(page.locator('.events')).toContainText('(manual)');
  expect(await page.evaluate(previous => previous === window.document, documentHandle)).toBe(true);
  expect(external).toEqual([]);
  expect(errors).toEqual([]);
});

test('request failures are visible and recoverable', async ({ page }) => {
  await page.goto('/');
  const beforeServer = (await page.locator('#current-server').textContent())?.trim();
  await page.route('**/actions/rotate', route => route.fulfill({ status: 500, body: 'failure' }));
  await page.getByRole('button', { name: 'Rotate Now' }).click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.locator('#current-server')).toHaveText(beforeServer ?? '');

  await page.unroute('**/actions/rotate');
  await page.getByRole('button', { name: 'Rotate Now' }).click();
  await expect(page.getByRole('alert')).toBeHidden();
  await expect(page.locator('#current-server')).not.toHaveText(beforeServer ?? '');
});

test('rotate form still works without JavaScript', async ({ browser, baseURL }) => {
  const context = await browser.newContext({ javaScriptEnabled: false, baseURL });
  try {
    const page = await context.newPage();
    await page.goto('/');
    const beforeServer = (await page.locator('#current-server').textContent())?.trim();
    await page.getByRole('button', { name: 'Rotate Now' }).click();
    await expect(page.locator('#current-server')).not.toHaveText(beforeServer ?? '');
    await expect(page.getByRole('status')).toHaveText('CONNECTED');
  } finally {
    await context.close();
  }
});