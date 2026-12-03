import { defineConfig } from "@playwright/test";

// Needs target/debug/hermesd, plugins/web/hermes-web and ui/dist built first (./scripts/check.sh does).
export default defineConfig({
  testDir: "e2e",
  timeout: 60_000,
  workers: 1,
  reporter: "list",
  use: { browserName: "chromium", trace: "retain-on-failure" },
});
