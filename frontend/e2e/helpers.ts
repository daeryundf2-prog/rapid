import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type APIRequestContext, expect, type Page } from "@playwright/test";

/** Token of the server e2e/start-server.mjs starts. */
export const TOKEN = "e2e-token";
export const HEADERS = { "X-RapidTriage-Token": TOKEN };

/** Run the bundled sample case into a new scratch folder (`prefix` names it). */
export async function runSampleCase(
  request: APIRequestContext,
  prefix: string,
): Promise<{ runId: string; outputDir: string }> {
  const outputDir = mkdtempSync(join(tmpdir(), prefix));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: outputDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  const body = (await response.json()) as { run?: { run_id?: string } };
  const runId = body.run?.run_id ?? "";
  expect(runId).not.toBe("");
  return { runId, outputDir };
}

/** Sign in through the `#token=` launch fragment, then go to a route. */
export async function openRoute(page: Page, hash: string) {
  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  await page.evaluate((next) => {
    window.location.hash = next;
  }, hash);
}

/** Sign in through session storage and load a route as the first page. */
export async function loadRoute(page: Page, hash: string) {
  await page.addInitScript((token) => sessionStorage.setItem("rapidtriage.authToken", token), TOKEN);
  await page.goto(`/v2/${hash}`);
}

/** `openRoute`, then wait for the list pane. */
export async function openList(page: Page, hash: string) {
  await openRoute(page, hash);
  await expect(page.getByTestId("grid-region")).toBeVisible();
}

/**
 * WHY: The server can still write run output (case DB, search history) under the scratch directory
 * after the last response; a leftover temporary directory must not change the evidence checks' verdict.
 */
export function removeScratch(dir: string) {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  } catch (error) {
    console.warn(`left scratch directory ${dir}: ${error}`);
  }
}
