import { expect, test } from '@playwright/test';
import { MANUAL_ZONES } from './env';
import { gotoZones, zoneRow } from './helpers';

const manual = Object.values(MANUAL_ZONES);

test.describe('zones', () => {
  test('list shows the manual roll zones', async ({ page }) => {
    await gotoZones(page);
    await expect(page.getByTestId('zones-table')).toBeVisible();
    for (const apex of manual) await expect(zoneRow(page, apex)).toBeVisible();
  });

  test('filter narrows the list and syncs ?q=', async ({ page }) => {
    await gotoZones(page);
    const total = await page.getByTestId('zone-row').count();

    await page.getByTestId('zone-filter').fill('manual-');
    await expect(page).toHaveURL(/[?&]q=manual-/);
    // Exactly the three manual roll zones (and no others matching "manual-").
    await expect(page.getByTestId('zone-row')).toHaveCount(manual.length);
    for (const apex of manual) await expect(zoneRow(page, apex)).toBeVisible();

    await page.getByTestId('zone-filter').fill('no-such-zone-xyz');
    await expect(page.getByTestId('zone-row')).toHaveCount(0);
    await expect(page.getByTestId('zones-no-match')).toBeVisible();

    await page.getByTestId('zone-filter').fill('');
    await expect(page.getByTestId('zone-row')).toHaveCount(total);
  });

  test('row opens detail with keys; back returns to the list', async ({ page }) => {
    await gotoZones(page);
    await zoneRow(page, MANUAL_ZONES.zsk).click();

    const detail = page.getByTestId('zone-detail');
    await expect(detail).toBeVisible();
    await expect(page.getByTestId('zone-detail-apex')).toHaveText(MANUAL_ZONES.zsk);
    await expect(page).toHaveURL(/apex=manual-zsk-roll/);
    await expect(detail.getByRole('heading', { name: 'Signing keys' })).toBeVisible();
    await expect(detail.locator('table tbody tr').first()).toBeVisible();
    const about = detail.getByTestId('zone-about');
    await expect(about).toBeVisible();
    await about.locator('summary').click();
    await expect(detail.getByRole('heading', { name: 'Provenance' })).toBeVisible();
    await expect(detail.getByRole('heading', { name: 'Ingress' })).toBeVisible();

    await page.getByTestId('zone-back').click();
    await expect(detail).toBeHidden();
    await expect(page.getByTestId('zones-table')).toBeVisible();
  });

  test('detail deep link and roll teaser', async ({ page }) => {
    await gotoZones(page, `&apex=${encodeURIComponent(MANUAL_ZONES.csk)}`);
    await expect(page.getByTestId('zone-detail-apex')).toHaveText(MANUAL_ZONES.csk);

    await page.getByTestId('zone-open-roll').click();
    await expect(page.getByTestId('view-roll')).toBeVisible();
    await expect(page).toHaveURL(/view=roll/);
    await expect(page).toHaveURL(/apex=manual-csk-roll/);
  });
});
