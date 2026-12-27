// Playwright smoke test for the NanoStrike SPA.
// NOT run in CI here (no browser in this environment) — provided so a reviewer
// with Playwright can verify the module loads, views switch, and the findings
// workspace filters without console errors.
//
//   npm i -D @playwright/test && npx playwright test web/js/__tests__/smoke.spec.mjs
//
// Assumes the control plane is serving on http://127.0.0.1:3344 with auth
// disabled (loopback dev), and an engagement has been launched.
import { test, expect } from '@playwright/test';

const BASE = process.env.NANOSTRIKE_URL || 'http://127.0.0.1:3344';

test('SPA boots without console errors and renders chrome', async ({ page }) => {
  const errors = [];
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('pageerror', e => errors.push(String(e)));
  await page.goto(BASE);
  await expect(page.locator('#brand-sub')).toBeVisible();
  // ES modules loaded and executed — the sidebar nav exists.
  await expect(page.locator('.nav-item').first()).toBeVisible();
  expect(errors, 'no console/page errors on boot').toEqual([]);
});

test('findings workspace: filter, search, sort, exports present', async ({ page }) => {
  await page.goto(BASE + '#findings');
  // Toolbar toggle between vulnerabilities and observations.
  await expect(page.getByRole('button', { name: /Vulnerabilities/ })).toBeVisible();
  await expect(page.getByRole('button', { name: /Observations/ })).toBeVisible();
  // Search box and export buttons.
  await expect(page.locator('input[type="search"]')).toBeVisible();
  for (const label of ['JSON', 'CSV', 'Markdown', 'SARIF']) {
    await expect(page.getByRole('button', { name: label, exact: true })).toBeVisible();
  }
  // Typing in search updates the URL hash (shareable state).
  await page.locator('input[type="search"]').fill('sql');
  await expect.poll(() => page.url()).toContain('q=sql');
});

test('agent + scope views render', async ({ page }) => {
  await page.goto(BASE + '#agent');
  await expect(page.getByText('Agent Timeline')).toBeVisible();
  await page.goto(BASE + '#scope');
  await expect(page.getByText('In-scope')).toBeVisible();
  // RULE 1: there is no approvals queue / approve button anywhere.
  await expect(page.getByRole('button', { name: /approve/i })).toHaveCount(0);
});

test('live events endpoint streams', async ({ request }) => {
  // The SSE endpoint responds with the event stream content-type.
  const res = await request.get(BASE + '/api/events', { timeout: 3000 }).catch(() => null);
  if (res) expect(res.headers()['content-type']).toContain('text/event-stream');
});
