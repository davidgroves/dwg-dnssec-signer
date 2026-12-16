import { expect, test } from '@playwright/test';
import { MANUAL_ZONES } from './env';
import { ensureLoggedIn } from './helpers';

test.describe('live SSE pills', () => {
  test('zone detail shows Live', async ({ page }) => {
    await ensureLoggedIn(page, `/?view=zones&apex=${encodeURIComponent(MANUAL_ZONES.zsk)}`);
    await expect(page.getByTestId('zone-live')).toBeVisible({ timeout: 15_000 });
  });

  test('roll timeline view shows Live', async ({ page }) => {
    await ensureLoggedIn(page, `/?view=roll&apex=${encodeURIComponent(MANUAL_ZONES.zsk)}`);
    await expect(page.getByTestId('roll-live')).toBeVisible({ timeout: 15_000 });
  });

  test('leaving the zone detail drops Live', async ({ page }) => {
    await ensureLoggedIn(page, `/?view=zones&apex=${encodeURIComponent(MANUAL_ZONES.zsk)}`);
    await expect(page.getByTestId('zone-live')).toBeVisible({ timeout: 15_000 });
    await page.getByTestId('zone-back').click();
    await expect(page.getByTestId('zone-live')).toBeHidden();
  });
});
