import { defineConfig, devices } from "@playwright/test";

// BASE_URL=https://… runs the same tests against a deployed copy.
const deployed = process.env.BASE_URL;

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? "github" : "list",
  use: { baseURL: deployed ?? "http://localhost:4173", trace: "retain-on-failure", actionTimeout: 5_000 },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  // The production build in the Workers runtime, so the real headers and API routes are what gets tested. Never reuse a
  // running server: a preview started before the last build answers 404 for the new files.
  webServer: deployed ? undefined : { command: "pnpm preview --port 4173 --strictPort", url: "http://localhost:4173", reuseExistingServer: false, timeout: 30_000 },
});
