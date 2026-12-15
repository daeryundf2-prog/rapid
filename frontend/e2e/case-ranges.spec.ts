import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";

// WHY: Case ranges summarize timeline timestamps; on files and documents the same bounds hid evidence (#122).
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

async function openPanel(page: Page, collection: string, run = runId) {
  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  await page.evaluate((next) => {
    window.location.hash = next;
  }, `#/case/${run}/explore/${collection}`);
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

test("S2 day chip includes the final minute in both the grid and the zoomed strip", async ({
  page,
  request,
}) => {
  const base = mkdtempSync(join(tmpdir(), "rt-v2-e2e-day-edge-"));
  try {
    const root = join(base, "evidence");
    const logs = join(root, "Windows", "System32", "winevt", "Logs");
    mkdirSync(logs, { recursive: true });
    const times = ["2026-04-24T23:59:30Z", "2026-04-24T23:59:59.999500Z", "2026-04-25T00:00:00Z"];
    writeFileSync(
      join(logs, "events.xml"),
      `<Events>${times
        .map(
          (time, index) => `<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
          <EventID>4624</EventID><TimeCreated SystemTime="${time}"/>
          <EventRecordID>${index + 1}</EventRecordID><Channel>Security</Channel></System></Event>`,
        )
        .join("")}</Events>`,
    );
    const response = await request.post("/api/runs", {
      headers: HEADERS,
      data: { root, mode: "fraud", output_dir: join(base, "run"), read_only: true, wait: true },
    });
    expect(response.status(), await response.text()).toBe(202);
    const { run_id: run }: { run_id: string } = await response.json();
    const group = await openPanel(page, "timeline?tz=UTC", run);
    const day = group.getByRole("button", { name: /^04-24 .*2건$/ });
    const zoom = page.waitForResponse((res) => {
      const url = new URL(res.url());
      return url.pathname.endsWith("/timeline-histogram") && url.searchParams.has("to");
    });
    await day.click();
    const result = await zoom;
    expect(result.ok()).toBe(true);
    await expect(page.getByTestId("grid-footer-total")).toHaveText("총 2건");
    const { parsed_events: zoomCount }: { parsed_events: number } = await result.json();
    expect(zoomCount).toBe(2);
    await expect(page.getByTestId("timeline-strip").locator(".tl-strip-count")).toHaveText(
      "현재 필터 기준 · 이벤트 2건 중 막대 2건 · UTC",
    );
  } finally {
    await page.close();
    removeScratch(base);
  }
});

/**
 * WHY: The server can still write run output (case DB, search history) under the scratch directory
 * after the last response; a leftover temporary directory must not change the evidence checks' verdict.
 */
function removeScratch(dir: string) {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  } catch (error) {
    console.warn(`left scratch directory ${dir}: ${error}`);
  }
}
