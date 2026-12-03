import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";

// craft-study S3 (review #123 P2): the viewer head's ↑ / ↓ keep the keyboard focus. Pressing one
// moves the grid row; the viewer row and the list position arrive in different renders, and the
// buttons must stay the same nodes (an end makes them aria-disabled, never natively disabled).
const TOKEN = "e2e-token";
const HEADERS = { "X-RapidTriage-Token": TOKEN };

let runId = "";

test.beforeAll(async ({ request }) => {
  const outputDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-detail-head-"));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: outputDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  // This spec's own run (another worker may register its sample run in between).
  runId = ((await response.json()) as { run?: { run_id?: string } }).run?.run_id ?? "";
  expect(runId).not.toBe("");
});

async function open(page: Page, hash: string) {
  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  await page.evaluate((next) => {
    window.location.hash = next;
  }, hash);
  await expect(page.getByTestId("grid-region")).toBeVisible();
}

const focusedLabel = (page: Page) =>
  page.evaluate(() => document.activeElement?.getAttribute("aria-label") ?? "");

/** Enter / Space on ↓ ↑ of the position group: the count moves, the focus stays on the button. */
async function stepWithKeys(page: Page) {
  const nav = page.getByRole("group", { name: "지금 조건의 목록에서 위치" });
  await expect(nav).toContainText(/^1 \/ \d+/);
  const down = nav.getByRole("button", { name: "다음 행 (J)" });
  const up = nav.getByRole("button", { name: "이전 행 (K)" });
  // The viewer settles first (opening it moves the focus into it once its row loads).
  await page.waitForLoadState("networkidle");
  await down.focus();
  await expect.poll(() => focusedLabel(page)).toBe("다음 행 (J)");
  await page.keyboard.press("Enter");
  await expect(nav).toContainText(/^2 \/ \d+/);
  await expect.poll(() => focusedLabel(page)).toBe("다음 행 (J)");
  await page.keyboard.press("Space");
  await expect(nav).toContainText(/^3 \/ \d+/);
  await expect.poll(() => focusedLabel(page)).toBe("다음 행 (J)");
  await up.focus();
  await page.keyboard.press("Enter");
  await expect(nav).toContainText(/^2 \/ \d+/);
  await page.keyboard.press("Enter");
  await expect(nav).toContainText(/^1 \/ \d+/);
  // The first row: ↑ is aria-disabled with its reason, still the focused node.
  await expect(up).toHaveAttribute("aria-disabled", "true");
  await expect.poll(() => focusedLabel(page)).toBe("이전 행 (K)");
  await page.keyboard.press("Enter");
  await expect(nav).toContainText(/^1 \/ \d+/);
  await expect.poll(() => focusedLabel(page)).toBe("이전 행 (K)");
}

test("S3 head ↑ / ↓ keep the keyboard focus (1440, viewer pane)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, `#/case/${runId}/explore/files`);
  const first = page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first();
  await first.click();
  await expect(page.getByTestId("detail-context")).toBeVisible();
  await stepWithKeys(page);
});

test("S3 head ↑ / ↓ keep the keyboard focus inside the 390 viewer drawer", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page, `#/case/${runId}/explore/files`);
  const first = page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first();
  await first.click();
  await first.focus();
  await page.keyboard.press("Enter");
  const head = page.getByTestId("detail-context");
  await expect(head).toBeVisible();
  await stepWithKeys(page);
  // Still inside the drawer's viewer, not on <body>.
  expect(
    await page.evaluate(() => Boolean(document.activeElement?.closest('[data-testid="detail-context"]'))),
  ).toBe(true);
});

test("S3 history from another run cannot step the active grid at a matching row key", async ({
  page,
  request,
}) => {
  const outputDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-detail-head-second-"));
  try {
    const response = await request.post("/api/sample-case/run", {
      headers: HEADERS,
      data: { output_dir: outputDir, overwrite: true, read_only: true },
    });
    expect(response.status()).toBe(201);
    const { run: created }: { run: { run_id: string } } = await response.json();
    const second = created.run_id;
    expect(second).not.toBe(runId);
    await page.setViewportSize({ width: 1440, height: 900 });
    await open(page, `#/case/${runId}/explore/files`);
    const first = page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first();
    const viewer = page.getByRole("region", { name: "원본 뷰어" });
    const title = viewer.getByRole("heading", { level: 2 }).first();
    const nav = viewer.getByRole("group", { name: "지금 조건의 목록에서 위치" });
    await first.click();
    await expect(nav).toContainText(/^1 \/ \d+/);
    const originalPath = (await title.getAttribute("title")) ?? "";
    expect(originalPath).not.toBe("");

    const secondGrid = page.waitForResponse(
      (res) => new URL(res.url()).pathname === `/api/runs/${second}/files`,
    );
    await page.evaluate((id) => {
      window.location.hash = `#/case/${id}/explore/files`;
    }, second);
    expect((await secondGrid).ok()).toBe(true);
    await first.click();
    await expect(title).toHaveAttribute("title", new RegExp(outputDir.split("/").at(-1) ?? ""));
    await expect(nav).toContainText(/^1 \/ \d+/);
    await viewer.getByRole("button", { name: "이전 대상 (Alt+←)" }).click();
    await expect(title).toHaveAttribute("title", originalPath);
    await expect(page).toHaveURL(new RegExp(`/case/${second}/`));
    await expect(nav).toContainText("–");
    await expect(nav.getByRole("button", { name: "다음 행 (J)" })).toHaveAttribute("aria-disabled", "true");
    await expect(nav.getByRole("button", { name: "이전 행 (K)" })).toHaveAttribute("aria-disabled", "true");

    await viewer.getByRole("button", { name: "다음 대상 (Alt+→)" }).click();
    await expect(nav).toContainText(/^1 \/ \d+/);
    await nav.getByRole("button", { name: "다음 행 (J)" }).click();
    await expect(nav).toContainText(/^2 \/ \d+/);
  } finally {
    rmSync(outputDir, { recursive: true, force: true });
  }
});
