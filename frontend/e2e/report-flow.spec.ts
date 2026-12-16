import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, type Locator, test } from "@playwright/test";

const file = "invoice-wire-transfer.txt";

/* WHY: both paths use real user controls after seeding the same synthetic evidence case. The menu
   path can run unchanged on the previous build, before the viewer gained its direct button. */
for (const path of ["menu", "direct"] as const) {
  test(`case → original → report → CSV (${path})`, async ({ page, request }, info) => {
    const output = info.outputPath("sample");
    const seed = await request.post("/api/sample-case/run", {
      headers: { "X-RapidTriage-Token": "e2e-token" },
      data: { output_dir: output, read_only: true },
    });
    expect(seed.status()).toBe(201);
    const runId: string = (await seed.json()).run.run_id;
    const original = readFileSync(join(output, "evidence", "Users", "alice", "Documents", file));
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/v2/#token=e2e-token");
    const recent = page.locator(`a.landing-case[href*="/case/${runId}/"]`);
    await expect(recent).toBeVisible();

    let clicks = 0;
    const click = async (control: Locator) => {
      await control.click();
      clicks++;
    };
    const download = async (control: Locator) => {
      const [result] = await Promise.all([page.waitForEvent("download"), click(control)]);
      return readFileSync(await result.path());
    };
    const start = performance.now();
    await click(recent);
    await click(page.locator('[data-stage="explore"]'));
    const search = page.getByRole("searchbox", { name: "이 목록에서 찾기" });
    await click(search);
    await search.fill("invoice-wire-transfer");
    await search.press("Enter");
    const row = page.getByRole("grid").locator("[data-row-key]");
    await expect(row).toHaveCount(1);
    await click(row.getByText(file, { exact: true }).first());
    const viewer = page.getByRole("region", { name: "원본 뷰어" });
    await expect(viewer.locator(".viewer-lines")).toContainText("INV-2026-0424");

    const beforeOriginal = performance.now();
    if (path === "menu") await click(viewer.getByTestId("viewer-actions-menu"));
    const bytes = await download(
      path === "menu"
        ? page.getByRole("menuitem", { name: "원본 열기" })
        : viewer.getByRole("button", { name: "원본 받기" }),
    );
    const originalMs = performance.now() - beforeOriginal;
    expect(bytes.equals(original)).toBe(true);

    await click(page.getByTestId("report-toggle"));
    await click(row.getByRole("checkbox", { name: `${file} 선택` }));
    const draft = page.getByTestId("report-download");
    await expect(draft).toBeEnabled();
    await click(page.locator(".report-detail summary"));
    const headers = await page.locator(".report-detail dt").allTextContents();
    const fields = await page.locator(".report-detail dd").allTextContents();
    const csv = (await download(draft)).toString("utf8");
    const totalMs = performance.now() - start;
    expect(headers).toHaveLength(11);
    expect(fields).toHaveLength(11);
    expect(fields[6]).toContain(file);
    expect(fields[9]).toContain(runId);
    const line = (cells: string[]) =>
      cells.map((v) => (/[",\r\n]/.test(v) ? `"${v.replaceAll('"', '""')}"` : v)).join(",");
    expect(csv).toBe(`\uFEFF${line(headers)}\r\n${line(fields)}\r\n`);
    console.log(JSON.stringify({ path, clicks, originalMs, totalMs }));
  });
}
