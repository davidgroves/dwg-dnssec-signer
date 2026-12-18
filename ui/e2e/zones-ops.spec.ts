import { expect, test } from '@playwright/test';
import { LAB, OPS_ZONE } from './env';
import { confirmModal, ensureUnfrozen, gotoZones, uiConfig } from './helpers';

test.describe('zone ops (freeze / unfreeze)', () => {
  test('freeze then unfreeze round-trip', async ({ page, request }) => {
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
    const cfg = await uiConfig(request);
    test.skip(!cfg.features?.zone_freeze, 'zone_freeze feature disabled');

    await ensureUnfrozen(request, OPS_ZONE);
    await gotoZones(page, `&apex=${encodeURIComponent(OPS_ZONE)}`);

    await page.getByTestId('zone-freeze').click();
    expect(await confirmModal(page)).toMatch(/Freeze/i);
    await expect(page.getByTestId('flash-ok')).toContainText(/frozen/i, { timeout: 20_000 });
    await expect(page.getByTestId('zone-gate-frozen')).toBeVisible({ timeout: 15_000 });

    await page.getByTestId('zone-freeze').click(); // label flips to Unfreeze
    expect(await confirmModal(page)).toMatch(/Unfreeze/i);
    await expect(page.getByTestId('flash-ok')).toContainText(/unfrozen/i, { timeout: 20_000 });
    await expect(page.getByTestId('zone-gate-frozen')).toBeHidden();
  });
});
