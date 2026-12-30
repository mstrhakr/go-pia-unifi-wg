import { test, expect } from '@playwright/test';

test('health endpoint returns JSON liveness and security headers', async ({ request }) => {
  const response = await request.get('/healthz');

  expect(response.status()).toBe(200);
  expect(response.headers()['content-type']).toBe('application/json');
  expect(await response.json()).toMatchObject({
    status: 'ok',
    configured: true,
    tunnel_status: 'CONNECTED',
    rotating: false,
    consecutive_failures: 0,
  });
  expect(response.headers()['x-content-type-options']).toBe('nosniff');
  expect(response.headers()['referrer-policy']).toBe('no-referrer');
  expect(response.headers()['content-security-policy']).toBe(
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  );
});

test('HEAD preserves health metadata without a body', async ({ request }) => {
  const response = await request.head('/healthz');

  expect(response.status()).toBe(200);
  expect(response.headers()['content-type']).toBe('application/json');
  expect(await response.body()).toHaveLength(0);
});

test('unknown paths are not served the landing page', async ({ request }) => {
  const response = await request.get('/missing');

  expect(response.status()).toBe(404);
  expect(await response.text()).toContain('404 page not found');
});

test('health endpoint rejects mutations', async ({ request }) => {
  const response = await request.post('/healthz');

  expect(response.status()).toBe(405);
  expect(response.headers().allow).toBe('GET, HEAD');
});

test('status partial returns HTML fragment instead of full page', async ({ request }) => {
  const response = await request.get('/partials/status', {
    headers: { 'HX-Request': 'true' },
  });

  expect(response.status()).toBe(200);
  expect(response.headers().vary).toContain('HX-Request');
  const html = await response.text();
  expect(html).toContain('CONNECTED');
  expect(html).toContain('PIA WireGuard (Demo)');
  expect(html).not.toContain('<!doctype');
});

test('htmx is served locally', async ({ request }) => {
  const response = await request.get('/static/htmx.min.js');

  expect(response.status()).toBe(200);
  expect(response.headers()['content-type']).toContain('javascript');
  expect(await response.text()).toContain('htmx');
});

test('rotate action rejects cross-origin requests and allows same-origin requests', async ({ request, baseURL }) => {
  const rejected = await request.post('/actions/rotate', {
    headers: { Origin: 'https://evil.example' },
  });
  expect(rejected.status()).toBe(403);

  const allowed = await request.post('/actions/rotate', {
    headers: {
      Origin: baseURL,
      'Sec-Fetch-Site': 'same-origin',
      'HX-Request': 'true',
    },
  });
  expect(allowed.status()).toBe(200);
  expect(await allowed.text()).toContain('privacy.network');
});

test('setup wizard endpoints are locked when daemon is configured', async ({ request, baseURL }) => {
  const response = await request.post('/setup/unifi/probe', {
    headers: {
      Origin: baseURL,
      'Sec-Fetch-Site': 'same-origin',
    },
    form: { unifi_url: 'https://192.168.1.1' },
  });
  expect(response.status()).toBe(404);
});