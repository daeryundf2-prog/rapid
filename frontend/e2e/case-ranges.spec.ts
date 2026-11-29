import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";

// craft-study S2 (review #122): the 사건 기간 quick ranges are the timeline listing's — their days
// and counts are its events' — so the other explorers do not offer them (사건 전체 emptied files and
// documents there), and on the timeline a range's count is the list it opens.
const TOKEN = "e2e-token";
const HEADERS = { "X-RapidTriage-Token": TOKEN };

let runId = "";

test.use({ viewport: { width: 1440, height: 900 } });

test.beforeAll(async ({ request }) => {
  const outputDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-case-ranges-"));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: outputDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  runId = ((await response.json()) as { run?: { run_id?: string } }).run?.run_id ?? "";
  expect(runId).not.toBe("");
});

async function openPanel(page: Page, collection: string) {
  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  await page.evaluate((next) => {
    window.location.hash = next;
  }, `#/case/${runId}/explore/${collection}`);
  await expect(page.getByTestId("grid-region")).toBeVisible();
  await page.getByTestId("filter-popover-button").first().click();
  return page.getByRole("dialog", { name: "조건" }).getByRole("group", { name: "시간 범위" });
}

for (const collection of ["files", "docs", "artifacts"]) {
  test(`S2 ${collection}: no 사건 기간 ranges, the reason instead`, async ({ page }) => {
    const group = await openPanel(page, collection);
    await expect(group.getByRole("group", { name: "커서 행 기준 범위" })).toBeVisible();
    await expect(group).toContainText("타임라인 목록에서 씁니다");
    await expect(group.getByRole("button", { name: /^사건 전체/ })).toHaveCount(0);
  });
}

test("S2 timeline: 사건 전체's count is the list it opens", async ({ page }) => {
  const group = await openPanel(page, "timeline");
  const whole = group.getByRole("button", { name: /^사건 전체/ });
  const label = (await whole.getAttribute("aria-label")) ?? "";
  const count = /([\d,]+)건$/.exec(label)?.[1] ?? "";
  expect(count).not.toBe("");
  await whole.click();
  await expect(page.getByTestId("grid-footer-total")).toHaveText(`총 ${count}건`);
});
