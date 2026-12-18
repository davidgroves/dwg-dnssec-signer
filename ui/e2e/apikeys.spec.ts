import { expect, test } from '@playwright/test';
import { LAB } from './env';
import { confirmModal, ensureLoggedIn, uiConfig } from './helpers';

test.describe('API keys', () => {
  test('mint then revoke a throwaway key', async ({ page, request }) => {
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
    const cfg = await uiConfig(request);
    test.skip(!cfg.features?.api_keys, 'api_keys feature disabled');

    const name = `ui-e2e-${Date.now()}`;
    await ensureLoggedIn(page, '/?view=settings');
    await expect(page.getByTestId('view-apikeys')).toBeVisible();

    await page.getByTestId('apikey-name').fill(name);
    await page.getByTestId('apikey-priv-read').check();
    await page.getByTestId('apikey-mint').click();
    await expect(page.getByTestId('apikey-minted')).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId('flash-err')).toBeHidden();

    const row = page.locator(`[data-testid="apikey-row"][data-key-name="${name}"]`);
    await expect(row).toBeVisible();
    await row.getByTestId('apikey-revoke').click();
    expect(await confirmModal(page)).toMatch(/Revoke/i);
    await expect(page.getByTestId('flash-ok')).toContainText(/revoked/i, { timeout: 20_000 });
    await expect(page.getByTestId('flash-err')).toBeHidden();
    // Row may show "revoked" or disappear depending on list filtering.
    await expect
      .poll(async () => {
        if ((await row.count()) === 0) return true;
        return /revoked/i.test((await row.textContent()) || '');
      }, { timeout: 15_000 })
      .toBe(true);
  });
});
