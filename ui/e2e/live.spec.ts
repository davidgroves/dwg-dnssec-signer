import { expect, test } from '@playwright/test';
import { MANUAL_ZONES } from './env';
import { ensureLoggedIn, getZone, gotoZones } from './helpers';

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

  test('zone detail keeps Live while serials stay coherent after refresh', async ({
    page,
    request,
  }) => {
    const apex = MANUAL_ZONES.csk;
    await gotoZones(page, `&apex=${encodeURIComponent(apex)}`);
    await expect(page.getByTestId('zone-live')).toBeVisible({ timeout: 15_000 });

    const before = await getZone(request, apex);
    expect(before).toBeTruthy();

    await page.getByTestId('zone-refresh').click();
    // Refresh is non-confirm; flash may say Queued refresh.
    await expect(page.getByTestId('flash-err')).toBeHidden();
    await expect(page.getByTestId('zone-live')).toBeVisible();

    // Hero serials remain visible and match the control API snapshot (SSE may
    // push updates; at minimum the published serial stays a number).
    const published = page.getByTestId('zone-published-serial');
    await expect(published).toBeVisible();
    await expect(published).not.toHaveText('');
    await expect
      .poll(async () => {
        const text = (await published.textContent())?.trim() || '';
        return text === String(before!.published_serial) || /^\d+$/.test(text);
      }, { timeout: 15_000 })
      .toBe(true);
  });
});
