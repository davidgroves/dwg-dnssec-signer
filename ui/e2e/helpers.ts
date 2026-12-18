import { expect, type APIRequestContext, type Page } from '@playwright/test';
import { LAB } from './env';

export type UiConfig = {
  proxy_auth_enabled?: boolean;
  features?: Record<string, boolean>;
  privileges?: string[];
  user?: { id?: string; email?: string } | null;
};

export type ReviewSummary = {
  id: string;
  zone: string;
  serial: number;
  path?: string;
  created_at?: number;
};

export type ZoneSummary = {
  apex: string;
  frozen?: boolean;
  blocked?: boolean;
  dirty?: boolean;
  review_pending?: boolean;
  published_serial?: number;
  working_serial?: number;
  unsigned_serial?: number;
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

export async function listZones(request: APIRequestContext): Promise<ZoneSummary[]> {
  const r = await request.get('/v1/zones');
  expect(r.ok(), `/v1/zones → ${r.status()}`).toBeTruthy();
  const body = await r.json();
  return (body.zones || []) as ZoneSummary[];
}

export async function getZone(request: APIRequestContext, apex: string): Promise<ZoneSummary | undefined> {
  const zones = await listZones(request);
  return zones.find((z) => z.apex === apex);
}

export async function listReviews(request: APIRequestContext): Promise<ReviewSummary[]> {
  const r = await request.get('/v1/reviews');
  expect(r.ok(), `/v1/reviews → ${r.status()}`).toBeTruthy();
  const body = await r.json();
  return (body.reviews || []) as ReviewSummary[];
}

/** True when rollover GET shows an active (non-terminal) roll. */
export async function rollIsActive(request: APIRequestContext, apex: string): Promise<boolean> {
  const r = await request.get(`/v1/zones/${encodeURIComponent(apex)}/rollover`);
  if (!r.ok()) return false;
  const body = await r.json();
  const phase = body?.roll?.phase as string | undefined;
  if (!phase) return false;
  return !['done', 'aborted', 'rolled_back'].includes(phase);
}

/**
 * Abort any in-flight roll so UI tests start from a known idle state.
 * Prefers safe-abort; falls back to hard abort. Ignores "nothing to abort".
 */
export async function ensureRollIdle(request: APIRequestContext, apex: string): Promise<void> {
  if (!(await rollIsActive(request, apex))) return;
  for (const path of ['safe-abort', 'abort'] as const) {
    const r = await request.post(`/v1/zones/${encodeURIComponent(apex)}/rollover/${path}`);
    if (r.ok() || r.status() === 404 || r.status() === 409) break;
  }
  // Give the UI/API a moment to settle; do not fail hard if still active (gates).
  for (let i = 0; i < 20; i++) {
    if (!(await rollIsActive(request, apex))) return;
    await new Promise((r) => setTimeout(r, 500));
  }
}

/** Ensure zone is not frozen (API). */
export async function ensureUnfrozen(request: APIRequestContext, apex: string): Promise<void> {
  const z = await getZone(request, apex);
  if (!z?.frozen) return;
  const r = await request.post(`/v1/zones/${encodeURIComponent(apex)}/unfreeze`);
  expect(r.ok(), `unfreeze ${apex} → ${r.status()}`).toBeTruthy();
}

/**
 * Prefer an existing held review. When UI_E2E_REVIEW_ZONE is set, try publish
 * once (parks only if that zone has review.mode=hold and is dirty).
 */
export async function ensureHeldReview(
  request: APIRequestContext,
): Promise<ReviewSummary | null> {
  const existing = await listReviews(request);
  if (existing.length) return existing[0];

  const seedZone = process.env.UI_E2E_REVIEW_ZONE?.trim();
  if (!seedZone) return null;

  const pending = (await listZones(request)).find((z) => z.apex === seedZone && z.review_pending);
  if (pending) {
    const again = await listReviews(request);
    return again.find((r) => r.zone === seedZone) || again[0] || null;
  }

  // Best-effort: publish may park when hold is configured and the zone is dirty.
  await request.post(`/v1/zones/${encodeURIComponent(seedZone)}/publish`);
  const after = await listReviews(request);
  return after.find((r) => r.zone === seedZone) || after[0] || null;
}

export const BASE = LAB.baseURL;
