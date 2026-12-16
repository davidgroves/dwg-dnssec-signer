import { expect, test, type Page } from '@playwright/test';
import { LAB, MANUAL_ZONES } from './env';
import { confirmModal, ensureLoggedIn, gotoRoll, uiConfig } from './helpers';

test.describe('rollover UI', () => {
  test.beforeEach(async ({ request }) => {
    const cfg = await uiConfig(request);
    test.skip(!cfg.features?.key_rollover, 'key_rollover feature disabled');
  });

  test('key roll index lists active rolls / picker', async ({ page }) => {
    await ensureLoggedIn(page, '/?view=roll');
    await expect(page.getByTestId('view-roll')).toBeVisible();
    await expect(page.getByTestId('roll-index')).toBeVisible();
    const select = page.getByTestId('roll-zone-select');
    for (const apex of Object.values(MANUAL_ZONES)) {
      await expect(select.locator(`option[value="${apex}"]`)).toHaveCount(1);
    }
  });

  test('zone picker opens a zone timeline', async ({ page }) => {
    await ensureLoggedIn(page, '/?view=roll');
    await page.getByTestId('roll-zone-select').selectOption(MANUAL_ZONES.zsk);
    await expect(page).toHaveURL(/apex=manual-zsk-roll/);
    const panel = page.getByTestId('strategy-panel');
    await expect(panel).toBeVisible({ timeout: 20_000 });
    await panel.locator('summary').click();
    await expect(panel).toContainText('Preset');
  });

  for (const [kind, apex] of Object.entries(MANUAL_ZONES)) {
    test(`${apex} uses the manual strategy (${kind})`, async ({ page }) => {
      await gotoRoll(page, apex);
      const panel = page.getByTestId('strategy-panel');
      await expect(panel).toContainText('Preset');
      await expect(panel).toContainText('manual');
      await expect(panel).toContainText('Auto-advance');
      await expect(panel.getByLabel('Strategy gates')).toBeVisible();
      // Either an active/finished roll summary, or the idle start form.
      await expect(
        page.locator('[data-testid="roll-summary"]:visible, [data-testid="roll-idle"]:visible').first(),
      ).toBeVisible();
    });
  }

  test('drive manual-zsk-roll: start (if idle) then Approve/Advance one step', async ({ page }) => {
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
    test.setTimeout(150_000);
    await gotoRoll(page, MANUAL_ZONES.zsk);

    const idle = page.getByTestId('roll-idle');
    const steps = page.getByTestId('roll-step');
    const current = page.locator('[data-testid="roll-step"][data-status="current"]');

    // Idle (none, or last roll done/aborted): start a ZSK pre-publication roll.
    if (await idle.isVisible()) {
      await page.getByTestId('roll-method').selectOption('zsk_pre_publication');
      await page.getByTestId('roll-start').click();
      expect(await confirmModal(page)).toContain('Start rollover');
      await expect(page.getByTestId('flash-ok')).toContainText('Rollover started', { timeout: 20_000 });
    }

    await expect(steps.first()).toBeVisible({ timeout: 20_000 });
    await expect(current).toHaveCount(1, { timeout: 20_000 });
    const phaseBefore = await current.getAttribute('data-phase');

    // Manual strategy: wait for propagation to clear, then operator clicks.
    // (Buttons are rendered per step and x-show hides them; match only the visible one.)
    const action = page
      .locator('[data-testid="roll-approve"]:visible, [data-testid="roll-advance"]:visible')
      .first();
    await expect(action).toBeVisible({ timeout: 100_000 });

    const label = await action.textContent();
    const kind = await action.getAttribute('data-testid');
    await action.click();
    if (kind === 'roll-approve') await confirmModal(page); // approve goes through the confirm modal
    // "Click to Advance" acts immediately (no modal).
    await expect(page.getByTestId('flash-err')).toBeHidden();
    await expect(page.getByTestId('flash-ok')).toContainText(/Approved|advanced/i, { timeout: 20_000 });

    // Timeline moves on (new current phase, or roll finished).
    await expect
      .poll(async () => advancedPast(page, phaseBefore), {
        timeout: 30_000,
        message: `still on phase ${phaseBefore} after "${label?.trim()}"`,
      })
      .toBe(true);
  });
});

async function advancedPast(page: Page, before: string | null): Promise<boolean> {
  const cur = page.locator('[data-testid="roll-step"][data-status="current"]');
  if ((await cur.count()) === 0) return true; // finished
  return (await cur.first().getAttribute('data-phase')) !== before;
}
