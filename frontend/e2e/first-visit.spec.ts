import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { reviewerAsked, TOKEN } from "./helpers";

test.use({ viewport: { width: 1440, height: 900 } });

test("a first visit: make a case, watch it run, read, judge and hand over the report", async ({
  page,
  context,
}, info) => {
  test.setTimeout(240_000);
  const folder = mkdtempSync(join(tmpdir(), "rt-e2e-first-visit-"));
  const documents = join(folder, "Users", "alice", "Documents");
  mkdirSync(documents, { recursive: true });
  for (let i = 0; i < 40; i += 1)
    writeFileSync(join(documents, `memo-${String(i).padStart(2, "0")}.txt`), `memo ${i}`, "utf8");
  writeFileSync(join(documents, "transfer.txt"), "wire transfer 4,200,000 KRW", "utf8");
  await context.addInitScript(
    ({ name, value }) => localStorage.setItem(name, value),
    reviewerAsked("").origins[0]?.localStorage[0] as { name: string; value: string },
  );
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(String(error)));

  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page.getByTestId("landing")).toBeVisible();
  await page.getByTestId("case-picker").click();
  await page.getByRole("button", { name: "케이스 만들기…" }).click();
  const wizard = page.getByRole("dialog", { name: "케이스 만들기" });
  await wizard.getByLabel("사건 번호").fill(`FIRST-${Date.now()}`);
  await wizard.getByTestId("wizard-next").click();
  const item = wizard.getByTestId("wizard-evidence").first();
  await item.getByLabel("증거 종류").selectOption("folder");
  await item.getByLabel("증거 경로").fill(folder);
  await wizard.getByTestId("wizard-next").click();
  await wizard.getByTestId("wizard-submit").click();
  await expect(page).toHaveURL(/#\/case\/[0-9a-f]+\/intake/);

  await page.locator('[data-stage="process"]').click();
  const status = page.getByTestId("process-run-status");
  await expect(status).toContainText(/대기|실행 중|완료/);
  await expect(status).toContainText("완료", { timeout: 180_000 });

  await page.locator('[data-stage="explore"]').click();
  await page.getByRole("treeitem", { name: /^문서, / }).click();
  await page.getByPlaceholder(/이 목록에서 찾기/).fill("transfer");
  const row = page.locator('[role="grid"] [role="row"][data-row-key]').filter({ hasText: "transfer.txt" });
  await expect(row).toHaveCount(1);
  await row.locator('[role="gridcell"]').nth(1).click();
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  await expect(viewer).toContainText("wire transfer 4,200,000 KRW");

  await expect(page.getByTestId("status-hint-scope")).toContainText("transfer.txt");
  await page.keyboard.press("r");
  await expect(row).toHaveAttribute("data-mark", "relevant");
  const [included] = await Promise.all([
    page.waitForResponse(
      (answer) =>
        answer.url().endsWith("/review-batch") &&
        (answer.request().postDataJSON() as { include_in_report?: boolean }).include_in_report === true,
    ),
    page.keyboard.press("Shift+R"),
  ]);
  expect(included.ok()).toBe(true);

  await page.locator('[data-stage="report"]').click();
  await expect(page.getByRole("region", { name: /^보고서에 들어갈 항목/ })).toContainText("transfer.txt");
  await page.getByRole("button", { name: "보고서 내보내기…" }).click();
  const dialog = page.getByRole("dialog", { name: "보고서 내보내기" });
  await dialog.getByLabel("형식").selectOption("html");
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    dialog.getByTestId("export-submit").click(),
  ]);
  const report = info.outputPath("report.html");
  await download.saveAs(report);
  expect(readFileSync(report, "utf8")).toContain("transfer.txt");
  expect(errors).toEqual([]);
});
