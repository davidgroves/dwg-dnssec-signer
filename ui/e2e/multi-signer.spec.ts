import { expect, test } from '@playwright/test';
import { LAB } from './env';

/**
 * Model 2 peer UI via ui-proxy `/dual0/` (dual-signer0). Soft-skips when the
 * dual stack is down — main signer E2E must still pass.
 *
 * Note: baseURL must end with `/` and navigations must be relative (no leading
 * `/`), otherwise Playwright resolves to the ui-proxy origin root (main signer).
 */
const dual0Base = LAB.dual0URL.replace(/\/?$/, '/');

test.describe('multi-signer UI (dual0)', () => {
  test.use({
    baseURL: dual0Base,
    httpCredentials: {
      username: LAB.user,
      password: LAB.pass,
      origin: new URL(LAB.baseURL).origin,
      send: 'always',
    },
  });

  test.beforeAll(async () => {
    const reachable = await fetch(dual0Base + 'ui/config', {
      headers: {
        Authorization: 'Basic ' + Buffer.from(`${LAB.user}:${LAB.pass}`).toString('base64'),
      },
      signal: AbortSignal.timeout(4000),
    }).then(
      (r) => r.ok,
      () => false,
    );
    test.skip(!reachable, `dual0 UI not reachable at ${dual0Base}`);
  });

  test('dual. zone detail shows peer DNSKEY / CSYNC section', async ({ page, request }) => {
    const cfg = await request.get('ui/config');
    test.skip(!cfg.ok(), '/ui/config failed on dual0');
    const body = await cfg.json();
    test.skip(!body.features?.multi_signer, 'multi_signer feature disabled on dual0');

    // Relative URL keeps the /dual0/ prefix (see comment above).
    await page.goto(`?view=zones&apex=${encodeURIComponent('dual.')}`);
    await expect(page.getByTestId('main')).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId('login-panel')).toBeHidden();
    await expect(page.getByTestId('zone-detail')).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId('zone-detail-apex')).toHaveText('dual.');
    await expect(page.getByTestId('peer-dnskeys')).toBeVisible();
    await expect(page.getByTestId('csync-set')).toBeVisible();
    await expect(page.getByTestId('csync-clear')).toBeVisible();
  });
});
