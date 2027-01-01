import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";
import { HEADERS, openList, removeScratch, reviewerAsked } from "./helpers";

test.use({ storageState: reviewerAsked(`http://127.0.0.1:${process.env.RAPIDTRIAGE_E2E_PORT || "8791"}`) });

let base = "";
let runId = "";

test.beforeAll(async ({ request }) => {
  test.setTimeout(240_000);
  base = mkdtempSync(join(tmpdir(), "rt-v2-export-"));
  const folder = join(base, "evidence", "Users", "kim", "Documents");
  mkdirSync(folder, { recursive: true });
  writeFileSync(join(folder, "계약서.txt"), "계약 내용");
  writeFileSync(join(folder, "견적서.txt"), "견적 내용");
  const created = await request.post("/api/runs", {
    headers: HEADERS,
    data: {
      root: join(base, "evidence"),
      mode: "fraud",
      output_dir: join(base, "run"),
      read_only: true,
      wait: true,
    },
    timeout: 200_000,
  });
  expect(created.status(), await created.text()).toBe(202);
  runId = ((await created.json()) as { run_id: string }).run_id;
});

test.afterAll(() => removeScratch(base));

async function openDialog(page: Page) {
  await openList(page, `#/case/${runId}/files`);
  const row = page.locator('[data-row-key^="files:"]').first();
  await row.click();
  await page.keyboard.press(" ");
  await page.keyboard.press("Shift+ArrowDown");
  await page.getByTestId("batch-bar.button.export").click();
  const dialog = page.getByRole("dialog", { name: "선택 항목 내보내기" });
  await expect(dialog).toBeVisible();
  return dialog;
}

test("exports the ticked files with their originals as one ZIP and lists it in the history", async ({
  page,
}) => {
  const dialog = await openDialog(page);
  await expect(dialog.getByRole("radio", { name: "엑셀 (XLSX)" })).toBeChecked();
  if (process.env.EXPORT_SHOT) await page.screenshot({ path: process.env.EXPORT_SHOT });
  await dialog.getByRole("radio", { name: "CSV" }).check();
  await dialog.getByRole("checkbox", { name: /원본 파일도 함께 넣기/ }).check();
  const downloading = page.waitForEvent("download");
  await dialog.getByTestId("selection-export-start").click();
  const download = await downloading;
  expect(download.suggestedFilename()).toMatch(/^selection-.*\.zip$/);
  const zip = readFileSync(await download.path());
  expect(zip.subarray(0, 2).toString()).toBe("PK");
  await expect(dialog.getByTestId("selection-export-done")).toContainText("원본 파일 2개를 함께 넣었습니다");
  if (process.env.EXPORT_SHOT)
    await page.screenshot({ path: process.env.EXPORT_SHOT.replace(".png", "-done.png") });
  const answer = await page.request.get(`/api/runs/${runId}/dashboard`, { headers: HEADERS });
  const { exports } = (await answer.json()) as { exports: Array<{ label: string; item_count: number }> };
  expect(exports[0]).toMatchObject({ label: "선택 항목 (CSV, 원본 파일 포함)", item_count: 2 });
});
