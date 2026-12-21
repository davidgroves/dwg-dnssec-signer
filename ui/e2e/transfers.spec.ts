import { expect, test, type APIRequestContext } from '@playwright/test';
import { ensureLoggedIn } from './helpers';

async function firstTransferId(request: APIRequestContext): Promise<string | null> {
  const r = await request.get('/v1/transfers');
  expect(r.ok(), `/v1/transfers → ${r.status()}`).toBeTruthy();
  const body = await r.json();
  return body.transfers?.[0]?.id || null;
}

test.describe('transfers', () => {
  test('list deep link shows the transfers page', async ({ page }) => {
    await ensureLoggedIn(page, '/?view=transfers');
    await expect(page.getByTestId('view-transfers')).toBeVisible();
    await expect(page.getByTestId('nav-transfers')).toHaveClass(/\bon\b/);
    await expect(page).toHaveURL(/view=transfers/);
    await expect(page.getByTestId('transfer-detail')).toBeHidden();
  });

  test('row opens a detail page and the URL is shareable', async ({ page, request }) => {
    await ensureLoggedIn(page, '/?view=transfers');
    await expect(page.getByTestId('view-transfers')).toBeVisible();

    const apiId = await firstTransferId(request);
    if (!apiId) {
      test.skip(true, 'lab has no transfer history yet');
      return;
    }

    await page.getByTestId('transfers-pause').click();
    const row = page.getByTestId('transfer-row').first();
    await expect(row).toBeVisible({ timeout: 15_000 });
    const id = (await row.getAttribute('data-id')) || apiId;
    await page.locator(`[data-testid="transfer-row"][data-id="${id}"]`).getByTestId('transfer-detail-btn').click();

    const detail = page.getByTestId('transfer-detail');
    await expect(detail).toBeVisible();
    await expect(page.getByTestId('view-transfers')).toBeHidden();
    await expect(page.getByTestId('transfer-detail-id')).toHaveText(id);
    await expect(page).toHaveURL(new RegExp(`[?&]id=${encodeURIComponent(id)}(?:&|$)`));
    await expect(detail.getByTestId('spark-short-note')).toBeVisible();
    await expect(detail.getByTestId('spark-short-note')).toContainText('10 seconds or more');

    const share = page.url();
    await page.goto(share);
    await expect(page.getByTestId('main')).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('transfer-detail')).toBeVisible();
    await expect(page.getByTestId('transfer-detail-id')).toHaveText(id);

    await page.getByTestId('transfer-back').click();
    await expect(page.getByTestId('view-transfers')).toBeVisible();
    await expect(page.getByTestId('transfer-detail')).toBeHidden();
    await expect(page).not.toHaveURL(/[?&]id=/);
  });

  test('detail deep link opens the same transfer', async ({ page, request }) => {
    const id = await firstTransferId(request);
    if (!id) {
      test.skip(true, 'lab has no transfer history yet');
      return;
    }
    await ensureLoggedIn(page, `/?view=transfers&id=${encodeURIComponent(id)}`);
    await expect(page.getByTestId('transfer-detail')).toBeVisible();
    await expect(page.getByTestId('transfer-detail-id')).toHaveText(id);
    await expect(page).toHaveURL(new RegExp(`[?&]id=${encodeURIComponent(id)}(?:&|$)`));
    const notsent = page.getByTestId('transfer-detail').locator('.facts > div.tip').filter({ hasText: 'Not sent bytes' });
    if (await page.getByTestId('transfer-detail-live').isVisible()) {
      if (await notsent.count()) {
        await expect(notsent).toHaveAttribute('data-tip', /not yet put on the wire/);
      }
    } else {
      await expect(notsent).toHaveCount(0);
    }
    const delivery = page.getByTestId('transfer-detail').locator('.facts > div.tip').filter({ hasText: 'Delivery rate' });
    if (await delivery.count()) {
      await expect(delivery.locator('dd')).toHaveText(/^\d+(\.\d+)?\s([kMGT]?b\/s)$/);
      await expect(delivery.locator('dd')).not.toHaveText(/^\d{7,}$/);
    }
    const detailJson = await request.get(`/v1/transfers/${encodeURIComponent(id)}`);
    expect(detailJson.ok()).toBeTruthy();
    const detailBody = await detailJson.json();
    const cwnd = page.getByTestId('transfer-detail').locator('.facts > div.tip').filter({ has: page.locator('dt', { hasText: /^cwnd$/ }) });
    if (detailBody.path?.rtt_us != null) {
      const rtt = page.getByTestId('transfer-detail').locator('.facts > div.tip').filter({ has: page.locator('dt', { hasText: /^RTT ms$/ }) });
      await expect(rtt).toHaveCount(1);
      await expect(rtt.locator('dd')).toHaveText(/^\d+(\.\d+)?$/);
      await expect(page.getByTestId('transfer-detail').locator('.facts > div.tip').filter({ has: page.locator('dt', { hasText: /^RTT µs$/ }) })).toHaveCount(0);
    }
    if (detailBody.path?.cwnd != null) {
      await expect(cwnd).toHaveCount(1);
      if (detailBody.path.source === 'tcp' && detailBody.path.mss) {
        await expect(cwnd.locator('dd')).toHaveText(/^\d+ × \d+ B MSS \(/);
      }
    }
    if (detailBody.path?.snd_wscale != null) {
      const snd = page.getByTestId('transfer-detail').locator('.facts > div.tip').filter({ has: page.locator('dt', { hasText: /^SND_WSCALE$/ }) });
      await expect(snd).toHaveCount(1);
      await expect(snd.locator('dd')).toHaveText(/^\d+ \(×\d+\)$/);
      await expect(snd).toHaveAttribute('data-tip', /Window Scale shift/);
    }
    if (detailBody.path?.rcv_wscale != null) {
      const rcv = page.getByTestId('transfer-detail').locator('.facts > div.tip').filter({ has: page.locator('dt', { hasText: /^RCV_WSCALE$/ }) });
      await expect(rcv).toHaveCount(1);
      await expect(rcv.locator('dd')).toHaveText(/^\d+ \(×\d+\)$/);
      await expect(rcv).toHaveAttribute('data-tip', /Window Scale shift/);
    }
  });

  test('sparkline opens a full-screen chart window with units', async ({ page, request }) => {
    const list = await request.get('/v1/transfers');
    expect(list.ok()).toBeTruthy();
    const body = await list.json();
    const long = (body.transfers || []).find((t: { elapsed_ms?: number; id?: string }) => Number(t.elapsed_ms || 0) >= 10000);
    if (!long?.id) {
      test.skip(true, 'lab has no transfer lasting 10 seconds or more');
      return;
    }
    await ensureLoggedIn(page, `/?view=transfers&id=${encodeURIComponent(long.id)}`);
    await expect(page.getByTestId('spark-bytes')).toBeVisible({ timeout: 15_000 });
    const popupPromise = page.waitForEvent('popup');
    await page.getByTestId('spark-bytes').click();
    const popup = await popupPromise;
    await expect(popup.getByTestId('chart-window')).toBeVisible({ timeout: 15_000 });
    await expect(popup.getByTestId('chart-title')).toHaveText('Throughput');
    await expect(popup.getByTestId('chart-y-unit')).toHaveText(/B\/s|KB\/s|MB\/s/);
    await expect(popup.getByTestId('chart-x-unit')).toHaveText('elapsed time (s)');
    await expect(popup.getByTestId('chart-y-tick').first()).toHaveText(/\d/);
    await expect(popup.getByTestId('chart-x-tick').first()).toHaveText(/s/);
    await expect(popup.getByTestId('chart-plot')).toBeVisible();
    await popup.getByTestId('chart-close').click();
  });

  test('unknown transfer id shows a missing state', async ({ page }) => {
    await ensureLoggedIn(page, '/?view=transfers&id=does-not-exist');
    await expect(page.getByTestId('transfer-detail')).toBeVisible();
    await expect(page.getByTestId('transfer-missing')).toBeVisible();
    await expect(page).toHaveURL(/[?&]id=does-not-exist/);
  });
});
