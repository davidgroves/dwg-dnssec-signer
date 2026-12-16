import { expect, request, test } from '@playwright/test';
import { LAB, controlToken } from './env';
import { ensureLoggedIn, uiConfig } from './helpers';

test.describe('auth (ui-proxy basic auth → control)', () => {
  test('anonymous request is challenged', async () => {
    // Plain fetch: Playwright's request.newContext() inherits the config's httpCredentials.
    const r = await fetch(LAB.baseURL + '/');
    expect(r.status).toBe(401);
    expect(r.headers.get('www-authenticate') || '').toMatch(/basic/i);
  });

  test('wrong password is rejected', async () => {
    const bad = await request.newContext({
      baseURL: LAB.baseURL,
      httpCredentials: { username: LAB.user, password: `${LAB.pass}-wrong`, send: 'always' },
    });
    expect((await bad.get('/v1/zones')).status()).toBe(401);
    await bad.dispose();
  });

  test('basic auth reaches the app shell with proxy identity', async ({ page, request }) => {
    await ensureLoggedIn(page);
    await expect(page.getByTestId('login-panel')).toBeHidden();
    await expect(page.getByTestId('nav')).toBeVisible();
    await expect(page.getByTestId('user-label')).toContainText(LAB.user);

    const cfg = await uiConfig(request);
    expect(cfg.proxy_auth_enabled).toBe(true);
    expect(cfg.user).toBeTruthy();
    expect(cfg.privileges).toContain('operator');
  });
});

// Break-glass Bearer login on the direct control listener (no proxy identity).
test.describe('auth (direct control, break-glass token)', () => {
  test.use({ baseURL: LAB.controlURL, httpCredentials: undefined });

  test.beforeAll(async () => {
    test.skip(!controlToken(), 'no control token (demo/secrets/control.token or UI_CONTROL_TOKEN)');
    const reachable = await fetch(LAB.controlURL + '/ui/config', { signal: AbortSignal.timeout(3000) }).then(
      (r) => r.ok,
      () => false,
    );
    test.skip(!reachable, `direct control listener not reachable at ${LAB.controlURL}`);
  });

  test('bad token is rejected, good token signs in', async ({ page }) => {
    await page.goto('/?view=zones');
    await expect(page.getByTestId('login-panel')).toBeVisible({ timeout: 15_000 });

    await page.getByTestId('login-token').fill('definitely-not-the-token');
    await page.getByTestId('login-submit').click();
    await expect(page.getByTestId('login-panel')).toBeVisible();
    await expect(page.getByTestId('login-error')).toContainText(/unauthorized/i);

    await page.getByTestId('login-token').fill(controlToken()!);
    await page.getByTestId('login-submit').click();
    await expect(page.getByTestId('main')).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('user-label')).toHaveText('break-glass');
    await expect(page.getByTestId('zone-row').first()).toBeVisible({ timeout: 20_000 });
  });
});
