import { expect, test } from '@playwright/test';
import { ensureLoggedIn, uiConfig } from './helpers';

const VIEW_TESTID: Record<string, string> = {
  zones: 'view-zones',
  transfers: 'view-transfers',
  roll: 'view-roll',
  reviews: 'view-reviews',
  settings: 'view-settings',
};

test.describe('routing (?view= / ?apex= / ?q=)', () => {
  test('default view is zones', async ({ page }) => {
    await ensureLoggedIn(page, '/');
    await expect(page.getByTestId('view-zones')).toBeVisible();
  });

  for (const view of ['settings', 'transfers', 'roll', 'reviews']) {
    test(`deep link ?view=${view}`, async ({ page }) => {
      await ensureLoggedIn(page, `/?view=${view}`);
      await expect(page.getByTestId(VIEW_TESTID[view])).toBeVisible();
      await expect(page.getByTestId('nav-' + view)).toHaveClass(/\bon\b/);
      await expect(page).toHaveURL(new RegExp(`view=${view}`));
    });
  }

  test('legacy ?view=dashboard lands on zones with status strip', async ({ page }) => {
    await ensureLoggedIn(page, '/?view=dashboard');
    await expect(page.getByTestId('view-zones')).toBeVisible();
    await expect(page).toHaveURL(/view=zones/);
    await expect(page.getByTestId('dashboard-grid')).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('dashboard-grid')).toContainText('Zones');
    await expect(page.getByTestId('dashboard-grid')).toContainText('Memory');
  });

  test('legacy ?view=daemon and ?view=apikeys map to Settings', async ({ page, request }) => {
    await ensureLoggedIn(page, '/?view=daemon');
    await expect(page.getByTestId('view-settings')).toBeVisible();
    await expect(page.getByTestId('view-daemon')).toBeVisible();
    await expect(page).toHaveURL(/view=settings/);

    const cfg = await uiConfig(request);
    await ensureLoggedIn(page, '/?view=apikeys');
    await expect(page.getByTestId('view-settings')).toBeVisible();
    if (cfg.features?.api_keys) {
      await expect(page.getByTestId('view-apikeys')).toBeVisible();
    }
  });

  test('nav buttons switch view and update the URL', async ({ page, request }) => {
    const cfg = await uiConfig(request);
    await ensureLoggedIn(page, '/');
    const views = ['settings', 'zones'];
    if (cfg.features?.key_rollover) views.push('roll');
    if (cfg.features?.review_hold) views.push('reviews');
    for (const v of views) {
      await page.getByTestId('nav-' + v).click();
      await expect(page.getByTestId(VIEW_TESTID[v])).toBeVisible();
      await expect(page).toHaveURL(new RegExp(`view=${v}`));
    }
  });

  test('reload preserves the view', async ({ page }) => {
    await ensureLoggedIn(page, '/?view=settings');
    await expect(page.getByTestId('view-settings')).toBeVisible();
    await page.reload();
    await expect(page.getByTestId('main')).toBeVisible();
    await expect(page.getByTestId('view-settings')).toBeVisible();
  });

  test('status strip shows live status', async ({ page }) => {
    await ensureLoggedIn(page, '/');
    await expect(page.getByTestId('dashboard-grid')).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('dashboard-grid')).toContainText('Zones');
    await expect(page.getByTestId('dashboard-grid')).toContainText('Memory');
  });

  test('?q= pre-fills the zone filter', async ({ page }) => {
    await ensureLoggedIn(page, '/?view=zones&q=manual-ksk');
    await expect(page.getByTestId('zone-filter')).toHaveValue('manual-ksk');
    await expect(page.getByTestId('zone-row')).toHaveCount(1);
    await expect(page.getByTestId('zone-row')).toHaveAttribute('data-apex', 'manual-ksk-roll.');
  });
});
