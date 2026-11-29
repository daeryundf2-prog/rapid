import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";

// craft-study S1 (review #125): the 계열 개요 bars stay inside their column (merged spans when it
// is narrow), and 타임라인에서 보기 opens that family's events of the span — the timeline total is
// the bar's count.
const TOKEN = "e2e-token";
const HEADERS = { "X-RapidTriage-Token": TOKEN };

let runId = "";

test.beforeAll(async ({ request }) => {
  const outputDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-family-overview-"));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: outputDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  runId = ((await response.json()) as { run?: { run_id?: string } }).run?.run_id ?? "";
  expect(runId).not.toBe("");
});

async function openIntake(page: Page, tz: string) {
  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  await page.evaluate(
    (next) => {
      window.location.hash = next;
    },
    `#/case/${runId}/intake?tz=${encodeURIComponent(tz)}`,
  );
  const section = page.getByTestId("dash-families");
  await expect(section.getByTestId("dash-family").first()).toBeVisible();
  return section;
}

const SIZES: ReadonlyArray<readonly [number, number]> = [
  [1440, 900],
  [390, 844],
];
for (const [width, height] of SIZES) {
  test(`S1 family bars stay inside their column (${width})`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    // A +05:30 zone: hourly server buckets cross its day boundaries, so they are the bars.
    const section = await openIntake(page, "Asia/Kolkata");
    const overflow = await section.evaluate((root) =>
      [...root.querySelectorAll(".dash-family-bars")].map((bars) => {
        const last = [...bars.querySelectorAll(".dash-family-bar")].at(-1);
        return last ? Math.round(last.getBoundingClientRect().right - bars.getBoundingClientRect().right) : 0;
      }),
    );
    expect(overflow.every((px) => px <= 0)).toBe(true);
  });
}

test("S1 타임라인에서 보기 opens that family's events of its busiest span", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const section = await openIntake(page, "Asia/Seoul");
  const row = section.getByTestId("dash-family").first();
  const label = (await row.locator(".dash-family-bars").getAttribute("aria-label")) ?? "";
  const expected = /([\d,]+)건$/.exec(label)?.[1] ?? "";
  expect(expected).not.toBe("");
  const sent = page.waitForRequest((req) => /\/timeline\?.*family=/.test(req.url()));
  await row.getByRole("button", { name: /타임라인에서 보기/ }).click();
  await sent;
  await expect(page).toHaveURL(/family=/);
  await expect(page.getByTestId("grid-footer-total")).toHaveText(`총 ${expected}건`);
});
