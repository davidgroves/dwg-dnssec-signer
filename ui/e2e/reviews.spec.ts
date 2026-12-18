import { expect, test } from '@playwright/test';
import { LAB } from './env';
import { confirmModal, ensureHeldReview, ensureLoggedIn, listReviews, uiConfig } from './helpers';

test.describe('reviews', () => {
  test('page loads; empty state or held rows', async ({ page, request }) => {
    const cfg = await uiConfig(request);
    test.skip(!cfg.features?.review_hold, 'review_hold feature disabled');

    await ensureLoggedIn(page, '/?view=reviews');
    await expect(page.getByTestId('view-reviews')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Reviews' })).toBeVisible();
    await page.getByTestId('reviews-refresh').click();

    const apiReviews = await listReviews(request);
    if (apiReviews.length === 0) {
      await expect(page.getByTestId('reviews-empty')).toBeVisible();
    } else {
      await expect(page.getByTestId('review-row').first()).toBeVisible();
      await expect(page.getByTestId('review-approve').first()).toBeVisible();
      await expect(page.getByTestId('review-reject').first()).toBeVisible();
    }
    await expect(page.getByTestId('flash-err')).toBeHidden();
  });

  test('reject a held review when one is available', async ({ page, request }) => {
    test.skip(!LAB.mutate, 'UI_E2E_MUTATE=0');
    const cfg = await uiConfig(request);
    test.skip(!cfg.features?.review_hold, 'review_hold feature disabled');

    const held = await ensureHeldReview(request);
    test.skip(
      !held,
      'no held review (set UI_E2E_REVIEW_ZONE with review.mode=hold + dirty publish, or park one via ctl)',
    );

    await ensureLoggedIn(page, '/?view=reviews');
    await page.getByTestId('reviews-refresh').click();
    const row = page.locator(`[data-testid="review-row"][data-review-id="${held!.id}"]`);
    await expect(row).toBeVisible({ timeout: 15_000 });
    await row.getByTestId('review-reject').click();
    expect(await confirmModal(page)).toMatch(/Reject|review/i);
    await expect(page.getByTestId('flash-ok')).toContainText(/rejected/i, { timeout: 20_000 });
    await expect(page.getByTestId('flash-err')).toBeHidden();

    const after = await listReviews(request);
    expect(after.find((r) => r.id === held!.id)).toBeUndefined();
  });
});
