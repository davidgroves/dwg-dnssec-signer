import { expect, test } from '@playwright/test';
import { LAB } from './env';
import { confirmModal, ensureLoggedIn } from './helpers';

test.describe('settings', () => {
  test('config dump Show loaded fills the pre', async ({ page }) => {
    await ensureLoggedIn(page, '/?view=settings');
    await expect(page.getByTestId('view-config-dump')).toBeVisible();
    await page.getByTestId('config-dump-loaded').click();
    const dump = page.getByTestId('config-dump');
    await expect(dump).toBeVisible({ timeout: 20_000 });
    await expect(dump).not.toHaveText('');
    await expect(dump).toContainText(/\[daemon\]|version\s*=/i);
    await expect(page.getByTestId('flash-err')).toBeHidden();
  });

  test('soft reload confirms and succeeds', async ({ page }) => {
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
    await ensureLoggedIn(page, '/?view=settings');
    await expect(page.getByTestId('daemon-controls')).toBeVisible();
    await page.getByTestId('daemon-reload').click();
    expect(await confirmModal(page)).toMatch(/Soft-reload|Reload/i);
    await expect(page.getByTestId('flash-ok')).toContainText(/reloaded/i, { timeout: 20_000 });
    await expect(page.getByTestId('flash-err')).toBeHidden();
  });
});
