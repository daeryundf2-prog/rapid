import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "@playwright/test";

// Smoke tests for the redesigned console (Layout.tsx testids: workbench-shell, tree-region,
// grid-region, viewer-region; viewer region is named "원본 뷰어"). Rewritten from the
// pre-redesign three-pane selectors (case-queue-pane, .run-item, provenance-block, ...).
const TOKEN = "e2e-token";
const HEADERS = { "X-RapidTriage-Token": TOKEN };

let runId = "";

test.beforeAll(async ({ request }) => {
  const outputDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-sample-"));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: outputDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  const list = await request.get("/api/runs", { headers: HEADERS });
  const body = (await list.json()) as { runs: Array<{ run_id: string }> };
  runId = body.runs[0]?.run_id ?? "";
  expect(runId).not.toBe("");
});

test("workbench shell renders the tree, grid and viewer regions and switches the colour mode", async ({
  page,
}) => {
  await page.goto(`/v2/#token=${TOKEN}`);

  // Token fragment must be captured and removed from the address bar.
  await expect(page).not.toHaveURL(/token=/);

  await expect(page.getByTestId("workbench-shell")).toBeVisible();
  // No case open: the landing card (visual-polish S10); a case shows tree, grid and viewer.
  await expect(page.getByTestId("landing")).toBeVisible();
  await page.evaluate((run) => {
    window.location.hash = `#/case/${run}/explore/files`;
  }, runId);
  await expect(page.getByTestId("tree-region")).toBeVisible();
  await expect(page.getByTestId("grid-region")).toBeVisible();
  await expect(page.getByTestId("viewer-region")).toBeVisible();
  await expect(page.getByTestId("statusbar")).toBeVisible();

  // The top-bar colour-mode menu sets the document mode attribute.
  await page.getByTestId("theme-menu").click();
  await page.getByRole("menuitemradio", { name: "라이트", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByTestId("theme-menu").click();
  await page.getByRole("menuitemradio", { name: /시스템 설정 따르기/ }).click();
});

test("status bar at 390, 768 and 1280: run facts, 기록 이름, zone and connection never overlap (F22)", async ({
  page,
}) => {
  await page.goto(`/v2/#token=${TOKEN}`);
  await page.evaluate((run) => {
    window.location.hash = `#/case/${run}/timeline`;
  }, runId);
  const bar = page.getByTestId("statusbar");
  for (const width of [390, 768, 1280]) {
    await page.setViewportSize({ width, height: 844 });
    await expect(bar.getByTestId("status-connection")).toHaveText("연결됨");
    await expect(bar.getByText("오류 0")).toBeVisible();
    // Every visible leaf fact in the bar, cut to its clipping ancestors (ContextHint yields by
    // clipping its own box): inside the bar, and no two overlapping.
    const boxes = await bar.evaluate((el) => {
      const barBox = el.getBoundingClientRect();
      const visible = (n: HTMLElement) => {
        const box = n.getBoundingClientRect();
        let [left, right] = [box.left, box.right];
        for (let p = n.parentElement; p && p !== el; p = p.parentElement) {
          if (getComputedStyle(p).overflowX === "visible") continue;
          const clip = p.getBoundingClientRect();
          [left, right] = [Math.max(left, clip.left), Math.min(right, clip.right)];
        }
        return { left, right, height: box.height };
      };
      return [...el.querySelectorAll<HTMLElement>("span, button, a, time")]
        .filter((n) => n.childElementCount === 0 && n.textContent?.trim())
        .map((n) => ({ text: n.textContent?.trim() ?? "", ...visible(n) }))
        .filter((b) => b.right - b.left > 0 && b.height > 0)
        .map((b) => ({ ...b, inside: b.left >= barBox.left - 0.5 && b.right <= barBox.right + 0.5 }));
    });
    expect(boxes.filter((b) => !b.inside).map((b) => `${width}: ${b.text}`)).toEqual([]);
    const overlaps: string[] = [];
    boxes.forEach((a, i) => {
      for (const b of boxes.slice(i + 1)) {
        if (a.left < b.right - 0.5 && b.left < a.right - 0.5)
          overlaps.push(`${width}: ${a.text} × ${b.text}`);
      }
    });
    expect(overlaps).toEqual([]);
  }
});

test("collection tree drives the grid and a row opens the viewer", async ({ page }) => {
  await page.goto(`/v2/#token=${TOKEN}`);
  await page.evaluate((run) => {
    window.location.hash = `#/case/${run}/artifacts`;
  }, runId);
  await expect(page.getByTestId("workbench-shell")).toBeVisible();

  // The tree node for artifacts keeps the case context and the grid shows its rows.
  const grid = page.getByRole("grid").first();
  await expect(grid).toBeVisible();
  const firstRow = page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first();
  await expect(firstRow).toBeVisible();

  // Opening a row shows the viewer region with its mode tabs.
  await firstRow.click();
  await page.keyboard.press("Enter");
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  await expect(viewer).toBeVisible();
  await expect(viewer.getByRole("tablist")).toBeVisible();
});

test("a keyboard user can release the search that emptied the file list", async ({ page }) => {
  await page.goto(`/v2/#token=${TOKEN}`);
  await page.evaluate((run) => {
    window.location.hash = `#/case/${run}/explore/files`;
  }, runId);
  const row = page.getByRole("grid").locator('[role="row"][data-index]').first();
  await expect(row).toBeVisible();
  const search = page.getByRole("searchbox", { name: "이 목록에서 찾기" });
  await search.fill("synthetic-absent-file");
  await search.press("Enter");
  const empty = page.getByTestId("grid-empty");
  const release = empty.getByRole("button", { name: "검색어 synthetic-absent-file 필터 해제" });
  await expect(release).toBeVisible();
  await release.focus();
  await release.press("Enter");
  await expect(search).toBeFocused();
  await expect(search).toHaveValue("");
  await expect(row).toBeVisible();
});
