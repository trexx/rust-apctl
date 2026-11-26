import { defineConfig } from "@playwright/test";

// The suite drives the built SPA, served by a real apctl that `informdump demo`
// feeds; global-setup.ts starts both, signs in and tears them down. It runs in the
// Playwright image (scripts/check.sh --e2e), whose browsers match this package's
// version.
export default defineConfig({
  testDir: "tests",
  globalSetup: "./global-setup.ts",
  // One apctl serves every test, and some tests change what it holds (an alias,
  // the import): one worker keeps them from seeing each other's changes.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [["list"], ["github"]] : "list",
  outputDir: "test-results",
  use: {
    // Set by the global setup, which runs before the workers load this file.
    baseURL: process.env.APCTL_E2E_URL,
    storageState: process.env.APCTL_E2E_STATE,
    locale: "en-GB",
    timezoneId: "Europe/London",
    viewport: { width: 1280, height: 900 },
    trace: "retain-on-failure",
  },
});
