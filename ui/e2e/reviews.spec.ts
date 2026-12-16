import { expect, test } from '@playwright/test';
import { ensureLoggedIn, uiConfig } from './helpers';

test.describe('reviews', () => {
  test('page loads; empty state or held rows', async ({ page, request }) => {
    const cfg = await uiConfig(request);
    test.skip(!cfg.features?.review_hold, 'review_hold feature disabled');

    await ensureLoggedIn(page, '/?view=reviews');
    await expect(page.getByTestId('view-reviews')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Reviews' })).toBeVisible();
    await page.getByTestId('reviews-refresh').click();

    const rows = page.locator('[data-testid="view-reviews"] tbody tr');
    if ((await rows.count()) === 0) {
      await expect(page.getByTestId('reviews-empty')).toBeVisible();
    }
    // Approve/Reject are deliberately not driven here (they publish or discard real candidates).
    await expect(page.getByTestId('flash-err')).toBeHidden();
  });
});
