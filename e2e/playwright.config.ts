/// <reference types="node" />

import { defineConfig, devices } from "@playwright/test";

import { baseURL } from "./support/demo.js";

export default defineConfig({
  testDir: "./tests",
  timeout: 30_000,
  fullyParallel: false,
  retries: process.env.CI ? 2 : 0,
  reporter: [
    ["html", { outputFolder: "playwright-report", open: "never" }],
    ["list"],
  ],
  use: {
    ...devices["Desktop Chrome"],
    baseURL,
    launchOptions: process.env.E2E_CHROMIUM_HOME
      ? { env: { ...process.env, HOME: process.env.E2E_CHROMIUM_HOME } }
      : {},
    // Credential and CDP calls can return private keys in trace events.
    trace: "off",
    video: "retain-on-failure",
  },
  projects: [{ name: "chromium-quickstart" }],
  webServer: {
    command: "cd .. && go run ./examples/quickstart",
    url: baseURL + "/me",
    reuseExistingServer: false,
  },
});
