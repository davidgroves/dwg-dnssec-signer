import { defineConfig, devices } from '@playwright/test';
import { LAB } from './e2e/env';

/**
 * Lab-only UI E2E: Caddy `ui-proxy` (basic auth demo/demo) → signer control UI.
 * Start the lab first (`demo/README.md`); see `ui/README.md`.
 */
export default defineConfig({
  testDir: './e2e',
  testMatch: '**/*.spec.ts',

  // Shared lab state (rollovers, zone gates): run serially.
  fullyParallel: false,
  workers: 1,

  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  timeout: 30_000,
  expect: { timeout: 10_000 },

  outputDir: process.env.PLAYWRIGHT_OUTPUT_DIR || 'test-results',
  reporter: [
    ['html', { open: 'never', outputFolder: process.env.PLAYWRIGHT_REPORT_DIR || 'playwright-report' }],
    ['list'],
  ],

  use: {
    baseURL: LAB.baseURL,
    httpCredentials: {
      username: LAB.user,
      password: LAB.pass,
      origin: new URL(LAB.baseURL).origin,
      send: 'always',
    },
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    actionTimeout: 10_000,
  },

  // Chromium first; add firefox / webkit once the first wave is stable.
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
