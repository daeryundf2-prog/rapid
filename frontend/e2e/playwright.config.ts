import { defineConfig } from "@playwright/test";
import { reviewerAsked } from "./helpers";

const baseURL = `http://127.0.0.1:${process.env.RAPIDTRIAGE_E2E_PORT || "8791"}`;

export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.ts",
  timeout: 90_000,
  retries: process.env.CI ? 1 : 0,
  webServer: {
    command: "node start-server.mjs",
    url: `${baseURL}/v2/`,
    reuseExistingServer: !process.env.CI,
    timeout: Number(process.env.PW_WEBSERVER_TIMEOUT_MS) || 60_000,
  },
  use: {
    baseURL,
    storageState: reviewerAsked(baseURL),
  },
});
