import { readFileSync } from "node:fs";
import { expect, type Page, type Request, test } from "@playwright/test";
import { openList, runSampleCase } from "./helpers";

let runId = "";

test.use({ viewport: { width: 1440, height: 900 } });

test.beforeEach(async ({ request }) => {
  ({ runId } = await runSampleCase(request, "rt-v2-e2e-late-verdict-"));
});

const included = (page: Page) => page.getByRole("region", { name: /^보고서에 들어갈 항목/ });
const intoReport = (request: Request) =>
  request.method() === "POST" &&
  request.url().endsWith("/review-batch") &&
  (request.postDataJSON() as { include_in_report?: boolean }).include_in_report === true;

/** WHY: evidence: the verdict on the first file is on its way to the server until `released` settles. */
async function includeFirstFile(page: Page, released: Promise<unknown>): Promise<string> {
  const row = page.locator('[role="grid"] [role="row"][data-row-key]').first();
  const cell = row.locator('[role="gridcell"]').nth(1);
  const name = (await cell.innerText()).trim();
  expect(name).toMatch(/\D{4}/);
  await cell.click();
  await page.route("**/review-batch", async (route) => {
    if (intoReport(route.request())) await released;
    await route.continue();
  });
  const asked = page.waitForRequest(intoReport);
  await page.keyboard.press("Shift+R");
  await asked;
  return name;
}

test("the report screen that was read while a verdict was being saved shows the verdict", async ({
  page,
}) => {
  let readOld = () => {};
  const old = new Promise<void>((resolve) => {
    readOld = resolve;
  });
  await openList(page, `#/case/${runId}/explore/files`);
  const name = await includeFirstFile(page, old);
  const saved = page.waitForResponse((answer) => intoReport(answer.request()));
  let first = true;
  await page.route(/\/review-map(\?|$)/, async (route) => {
    if (!first) return route.continue();
    first = false;
    const answer = await route.fetch();
    readOld();
    await saved;
    await route.fulfill({ response: answer });
  });
  await page.locator('[data-stage="report"]').click();
  expect((await saved).ok()).toBe(true);
  await expect(included(page)).toContainText(name);
});

test("a report asked for while a verdict is being saved holds the verdict", async ({ page }, info) => {
  await openList(page, `#/case/${runId}/explore/files`);
  const other = page.locator('[role="grid"] [role="row"][data-row-key]').nth(1);
  await other.locator('[role="gridcell"]').nth(1).click();
  const [stored] = await Promise.all([
    page.waitForResponse((answer) => intoReport(answer.request())),
    page.keyboard.press("Shift+R"),
  ]);
  expect(stored.ok()).toBe(true);

  let save = () => {};
  const held = new Promise<void>((resolve) => {
    save = resolve;
  });
  const name = await includeFirstFile(page, held);
  await page.locator('[data-stage="report"]').click();
  await page.getByRole("button", { name: "보고서 내보내기…" }).click();
  const dialog = page.getByRole("dialog", { name: "보고서 내보내기" });
  await dialog.getByLabel("형식").selectOption("html");
  const saved = page.waitForResponse((answer) => intoReport(answer.request()));
  const order: string[] = [];
  void saved.then(() => order.push("saved"));
  page.on("request", (request) => {
    if (request.method() === "POST" && request.url().endsWith("/case-report")) order.push("report");
  });
  const download = page.waitForEvent("download");
  await dialog.getByTestId("export-submit").click();
  await expect(dialog.getByTestId("export-submit")).toHaveAttribute("aria-disabled", "true");
  save();
  const report = info.outputPath("report.html");
  await (await download).saveAs(report);
  expect(order).toEqual(["saved", "report"]);
  expect(readFileSync(report, "utf8")).toContain(name);
});
