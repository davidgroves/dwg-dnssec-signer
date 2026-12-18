import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

/** Lab endpoints and credentials (override via env). */
export const LAB = {
  /** Caddy ui-proxy (basic auth → X-Auth-Request-* → control). */
  baseURL: process.env.UI_BASE_URL || 'http://127.0.0.1:19180',
  user: process.env.UI_USER || 'demo',
  pass: process.env.UI_PASS || 'demo',
  /** Direct control listener (break-glass Bearer token, no proxy identity). */
  controlURL: process.env.UI_CONTROL_URL || 'http://127.0.0.1:19101',
  /**
   * Mutating UI ops (rollover drive, freeze, strategy override, review reject, …).
   * Opt-in: set UI_E2E_MUTATE=1. Smoke runs leave lab state alone.
   */
  mutate: process.env.UI_E2E_MUTATE === '1',
  /** Dual-signer0 UI via ui-proxy path prefix (Model 2). Trailing slash optional. */
  dual0URL: process.env.UI_DUAL0_URL || 'http://127.0.0.1:19180/dual0/',
};

/** Zones provisioned by the lab for manual rollover work. */
export const MANUAL_ZONES = {
  zsk: 'manual-zsk-roll.',
  ksk: 'manual-ksk-roll.',
  csk: 'manual-csk-roll.',
} as const;

/** Prefer this apex for reversible zone ops (freeze / settings side-effects). */
export const OPS_ZONE = process.env.UI_E2E_OPS_ZONE || MANUAL_ZONES.csk;

/** Break-glass control token: UI_CONTROL_TOKEN or demo/secrets/control.token. */
export function controlToken(): string | null {
  if (process.env.UI_CONTROL_TOKEN) return process.env.UI_CONTROL_TOKEN.trim();
  const file =
    process.env.UI_CONTROL_TOKEN_FILE ||
    resolve(here, '../../demo/secrets/control.token');
  if (!existsSync(file)) return null;
  try {
    return readFileSync(file, 'utf8').trim() || null;
  } catch {
    return null;
  }
}
