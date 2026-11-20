import { defineConfig, devices } from "@playwright/test";

// Runs against the deployed dev stack. Needs AWS credentials for the dev account
// (the E2E password is read from SSM and the SBOM is uploaded to S3 directly).
export default defineConfig({
  testDir: "tests",
  timeout: 180_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "https://sbom-tracker.dev.devtools.site",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    ...devices["Desktop Chrome"],
  },
});
