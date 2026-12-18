import { expect, test, type Page } from '@playwright/test';
import { LAB, MANUAL_ZONES } from './env';
import { confirmModal, ensureRollIdle, gotoRoll, rollIsActive, uiConfig } from './helpers';

/**
 * One Approve/Advance step on manual-ksk-roll (mirrors ZSK drive). Always
 * safe-aborts afterward so the lab is not left mid-KSK roll.
 */
test.describe('KSK roll drive (mutate)', () => {
  test.beforeEach(async ({ request }) => {
    const cfg = await uiConfig(request);
    test.skip(!cfg.features?.key_rollover, 'key_rollover feature disabled');
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
  });

  test('drive one step on manual-ksk-roll then safe-abort', async ({ page, request }) => {
    test.setTimeout(180_000);
    const apex = MANUAL_ZONES.ksk;
    await ensureRollIdle(request, apex);
    await gotoRoll(page, apex);

    const idle = page.getByTestId('roll-idle');
    if (await idle.isVisible()) {
      await page.getByTestId('roll-method').selectOption('ksk_double_ksk');
      await page.getByTestId('roll-start').click();
      expect(await confirmModal(page)).toContain('Start rollover');
      await expect(page.getByTestId('flash-ok')).toContainText('Rollover started', { timeout: 20_000 });
    }

    const current = page.locator('[data-testid="roll-step"][data-status="current"]');
    await expect(current).toHaveCount(1, { timeout: 20_000 });
    const phaseBefore = await current.getAttribute('data-phase');

    const action = page
      .locator('[data-testid="roll-approve"]:visible, [data-testid="roll-advance"]:visible')
      .first();
    await expect(action, `waiting for Approve/Advance on phase ${phaseBefore}`).toBeVisible({
      timeout: 100_000,
    });
    const kind = await action.getAttribute('data-testid');
    await action.click();
    if (kind === 'roll-approve') await confirmModal(page);
    await expect(page.getByTestId('flash-err')).toBeHidden();
    await expect(page.getByTestId('flash-ok')).toContainText(/Approved|advanced/i, { timeout: 20_000 });

    await expect
      .poll(async () => advancedPast(page, phaseBefore), {
        timeout: 30_000,
        message: `still on phase ${phaseBefore}`,
      })
      .toBe(true);

    // Always tear down so later runs / lab scripts see an idle KSK zone.
    if (await rollIsActive(request, apex)) {
      await gotoRoll(page, apex);
      const abort = page.getByTestId('roll-safe-abort');
      if (await abort.isVisible()) {
        await abort.click();
        await confirmModal(page);
      } else {
        await ensureRollIdle(request, apex);
      }
    }
  });
});

async function advancedPast(page: Page, before: string | null): Promise<boolean> {
  const cur = page.locator('[data-testid="roll-step"][data-status="current"]');
  if ((await cur.count()) === 0) return true;
  return (await cur.first().getAttribute('data-phase')) !== before;
}
