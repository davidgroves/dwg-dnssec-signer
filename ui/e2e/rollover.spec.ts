import { expect, test, type Page } from '@playwright/test';
import { LAB, MANUAL_ZONES } from './env';
import {
  confirmModal,
  ensureLoggedIn,
  ensureRollIdle,
  gotoRoll,
  rollIsActive,
  uiConfig,
} from './helpers';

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
    const select = page.getByTestId('roll-zone-select');
    await expect(select.locator(`option[value="${MANUAL_ZONES.zsk}"]`)).toHaveCount(1, {
      timeout: 20_000,
    });
    await select.selectOption(MANUAL_ZONES.zsk);
    // Alpine @change → openRoll; retry once if the URL did not pick up apex=.
    if (!/apex=manual-zsk-roll/.test(page.url())) {
      await select.selectOption('');
      await select.selectOption(MANUAL_ZONES.zsk);
    }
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

  test('strategy override save then clear', async ({ page, request }) => {
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
    // Prefer CSK: less likely mid-roll than ZSK/KSK drive zones.
    const apex = MANUAL_ZONES.csk;
    // Idempotent API clear so the UI starts without an override badge.
    await request.delete(`/v1/zones/${encodeURIComponent(apex)}/rollover/strategy`);
    await gotoRoll(page, apex);

    const panel = page.getByTestId('strategy-panel');
    async function expandStrategy() {
      await panel.evaluate((el) => {
        (el as HTMLDetailsElement).open = true;
      });
      const reason = panel.getByTestId('strategy-reason');
      await reason.scrollIntoViewIfNeeded();
      await expect(reason).toBeVisible({ timeout: 15_000 });
    }
    await expandStrategy();

    await panel.getByTestId('strategy-reason').fill('ui-e2e override round-trip');
    await panel.getByTestId('strategy-save').click();
    await expect(page.getByTestId('flash-ok')).toContainText(/override set/i, { timeout: 20_000 });
    // openRoll after save may collapse the fold — re-expand before Clear.
    await expandStrategy();
    await expect(panel.locator('.strategy-override-meta')).toBeVisible();
    await expect(panel).toContainText('ui-e2e override round-trip');

    const clearBtn = panel.getByTestId('strategy-clear');
    await clearBtn.scrollIntoViewIfNeeded();
    await expect(clearBtn).toBeVisible();
    await clearBtn.click();
    expect(await confirmModal(page)).toMatch(/Clear strategy override/i);
    await expect(page.getByTestId('flash-ok')).toContainText(/cleared/i, { timeout: 20_000 });
    await expandStrategy();
    await expect(panel.locator('.strategy-override-meta')).toBeHidden();

    const z = await request.get(`/v1/zones/${encodeURIComponent(apex)}/rollover/strategy`);
    expect(z.ok()).toBeTruthy();
    const body = await z.json();
    expect(body.overridden).toBeFalsy();
  });

  test('drive manual-zsk-roll: start (if idle) then Approve/Advance one step', async ({
    page,
    request,
  }) => {
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
    test.setTimeout(150_000);

    const apex = MANUAL_ZONES.zsk;
    // Known idle start: abort any leftover mid-roll from a prior run.
    await ensureRollIdle(request, apex);
    await gotoRoll(page, apex);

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

    // Manual strategy: wait for lab ~10s propagation gate, then operator clicks.
    // (Buttons are rendered per step and x-show hides them; match only the visible one.)
    const action = page
      .locator('[data-testid="roll-approve"]:visible, [data-testid="roll-advance"]:visible')
      .first();
    await expect(action, `waiting for Approve/Advance on phase ${phaseBefore}`).toBeVisible({
      timeout: 100_000,
    });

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

  test('safe-abort in-flight manual-zsk-roll after mutate drive', async ({ page, request }) => {
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
    test.setTimeout(60_000);

    const apex = MANUAL_ZONES.zsk;
    // Teardown for the drive test (or leftover mid-roll): prefer UI safe-abort.
    if (!(await rollIsActive(request, apex))) {
      test.skip(true, 'no active roll to abort');
    }

    await gotoRoll(page, apex);
    const abort = page.getByTestId('roll-safe-abort');
    if (await abort.isVisible()) {
      await abort.click();
      await confirmModal(page);
      await expect(page.getByTestId('flash-err')).toBeHidden();
      await expect(page.getByTestId('flash-ok')).toBeVisible({ timeout: 20_000 });
    } else {
      // Fallback when UI hides safe-abort (e.g. terminal / blocked): API abort.
      await ensureRollIdle(request, apex);
    }
  });
});

async function advancedPast(page: Page, before: string | null): Promise<boolean> {
  const cur = page.locator('[data-testid="roll-step"][data-status="current"]');
  if ((await cur.count()) === 0) return true; // finished
  return (await cur.first().getAttribute('data-phase')) !== before;
}
