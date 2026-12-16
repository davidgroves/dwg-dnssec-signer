import { expect, type APIRequestContext, type Page } from '@playwright/test';
import { LAB } from './env';

export type UiConfig = {
  proxy_auth_enabled?: boolean;
  features?: Record<string, boolean>;
  privileges?: string[];
  user?: { id?: string; email?: string } | null;
};

/** Open a path (e.g. `/?view=roll&apex=x.`) with basic auth (from config) and wait for the app shell. */
export async function ensureLoggedIn(page: Page, path = '/'): Promise<void> {
  await page.goto(path);
  await expect(page.getByTestId('main')).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId('login-panel')).toBeHidden();
}

/** Logged in; zones table has a row (or, with `&apex=…`, the zone detail is open). */
export async function gotoZones(page: Page, query = ''): Promise<void> {
  await ensureLoggedIn(page, `/?view=zones${query}`);
  if (query.includes('apex=')) {
    await expect(page.getByTestId('zone-detail')).toBeVisible({ timeout: 20_000 });
    return;
  }
  await expect(page.getByTestId('zone-row').first()).toBeVisible({ timeout: 20_000 });
}

/** Deep-link to a zone's key-roll screen and wait for the timeline/idle UI to settle. */
export async function gotoRoll(page: Page, apex: string): Promise<void> {
  await ensureLoggedIn(page, `/?view=roll&apex=${encodeURIComponent(apex)}`);
  const panel = page.getByTestId('strategy-panel');
  await expect(panel).toBeVisible({ timeout: 20_000 });
  // Strategy details start collapsed; open for callers that assert gates/preset.
  const summary = panel.locator('summary');
  if (await summary.isVisible()) {
    const open = await panel.evaluate((el) => (el as HTMLDetailsElement).open);
    if (!open) await summary.click();
  }
}

export async function uiConfig(request: APIRequestContext): Promise<UiConfig> {
  const r = await request.get('/ui/config');
  expect(r.ok(), `/ui/config → ${r.status()}`).toBeTruthy();
  return r.json();
}

export function zoneRow(page: Page, apex: string) {
  return page.locator(`[data-testid="zone-row"][data-apex="${apex}"]`);
}

/** Click the confirm modal's primary button (UI uses a modal for state changes). */
export async function confirmModal(page: Page): Promise<string> {
  const modal = page.getByTestId('confirm-modal');
  await expect(modal).toBeVisible();
  const title = (await page.getByTestId('confirm-title').textContent()) || '';
  await page.getByTestId('confirm-yes').click();
  await expect(modal).toBeHidden();
  return title;
}

export const BASE = LAB.baseURL;
