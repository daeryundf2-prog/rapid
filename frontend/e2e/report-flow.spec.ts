import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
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
    await expect(page.locator(".report-detail dl")).toBeVisible({ timeout: 5_000 });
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

test("report checklist distinguishes an unavailable review board from zero candidates", async ({
  page,
  request,
}, info) => {
  const headers = { "X-RapidTriage-Token": "e2e-token" };
  const seed = await request.post("/api/sample-case/run", {
    headers,
    data: { output_dir: info.outputPath("sample"), read_only: true },
  });
  expect(seed.status()).toBe(201);
  const runId: string = (await seed.json()).run.run_id;
  const note = "합성 사건의 보고서 검토 근거";
  const bookmark = await request.post(`/api/runs/${runId}/bookmarks`, {
    headers,
    data: { source: "files", pointer: "/candidates/0", include_in_report: true, note },
  });
  expect(bookmark.ok(), await bookmark.text()).toBe(true);

  let offline = false;
  const summary = `**/api/runs/${runId}/report-summary*`;
  await page.route(summary, (route) =>
    offline
      ? route.fulfill({ status: 503, json: { detail: "review list temporarily offline" } })
      : route.continue(),
  );
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/v2/#token=e2e-token");
  await page.locator(`a.landing-case[href*="/case/${runId}/"]`).click();
  offline = true;
  const started = performance.now();
  await Promise.all([
    page.waitForResponse(
      (response) => response.url().includes(`/api/runs/${runId}/report-summary`) && response.status() === 503,
    ),
    page.locator('[data-stage="report"]').click(),
  ]);
  const checklist = page.getByRole("region", { name: "보고 전 점검" });
  const preview = page.getByRole("region", { name: /^보고서에 들어갈 항목/ });
  const failure = checklist.getByRole("alert");
  await expect(failure.or(checklist.getByTestId("report-checklist"))).toBeVisible();
  await page.screenshot({ path: info.outputPath("review-unavailable.png") });
  await expect(failure).toContainText("판정 목록을 불러오지 못했습니다", { timeout: 3_000 });
  await expect(preview.getByText("보고서에 포함한 항목이 없습니다.")).toHaveCount(0);
  await expect(checklist.getByTestId("report-checklist")).toHaveCount(0);
  const failedMs = performance.now() - started;

  const retry = failure.getByRole("button", { name: "다시 불러오기" });
  offline = false;
  const retryStarted = performance.now();
  await retry.focus();
  await retry.press("Enter");
  await expect(preview.getByRole("table")).toContainText(note);
  const inclusion = checklist
    .getByTestId("report-checklist")
    .getByRole("listitem")
    .filter({
      has: page.getByText("보고서 포함", { exact: true }),
    });
  await expect(inclusion).toContainText("그중 case.json 북마크 1건");
  await expect(preview.getByRole("heading")).toHaveText("보고서에 들어갈 항목 1건");
  await expect(failure).toHaveCount(0);
  await expect(checklist).toBeFocused();
  const retryMs = performance.now() - retryStarted;
  await page.screenshot({ path: info.outputPath("review-recovered.png") });

  // WHY: the formal report generated right after the recovery carries the verdict the recovered page showed.
  await page.getByTestId("report-export-primary").click();
  const dialog = page.getByRole("dialog", { name: "보고서 내보내기" });
  await expect(dialog.getByText("보고서 포함 1건")).toBeVisible();
  await dialog.getByLabel("보고서 형식").selectOption("md");
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    dialog.getByTestId("export-submit").click(),
  ]);
  const report = readFileSync(await download.path()).toString("utf8");
  expect(report).toContain("- 보고서 포함 후보 수: 1");
  expect(report).toContain(note);
  console.log(
    JSON.stringify({ flow: "report-review-recovery", failedMs, retryMs, reportBytes: report.length }),
  );
});

/* WHY: a 500 `bulk-write-committed` means the case DB committed the verdict include and only a finishing step failed.
   The real server write goes through; only its answer is replaced, so the page must show it as saved, reload the
   tallies from the server, and undo exactly that write. */
test("bulk include answered 500 bulk-write-committed is shown as saved and undone in one click", async ({
  page,
  request,
}, info) => {
  const headers = { "X-RapidTriage-Token": "e2e-token" };
  const seed = await request.post("/api/sample-case/run", {
    headers,
    data: { output_dir: info.outputPath("sample"), read_only: true },
  });
  expect(seed.status()).toBe(201);
  const runId: string = (await seed.json()).run.run_id;
  const ensured = await request.post(`/api/runs/${runId}/case-db/ensure`, { headers, data: {} });
  expect(ensured.ok(), await ensured.text()).toBe(true);
  const { database, case_id } = await ensured.json();
  const seeded = spawnSync(
    process.env.RAPIDTRIAGE_PYTHON || "python3",
    [
      fileURLToPath(new URL("./seed_review_marks.py", import.meta.url)),
      database,
      case_id,
      "--count",
      "3",
      "--included",
      "0",
    ],
    { encoding: "utf8" },
  );
  expect(seeded.status, seeded.stderr).toBe(0);

  let committedActionId = "";
  await page.route(`**/api/runs/${runId}/report-include-relevant`, async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    const real = await route.fetch();
    expect(real.status(), await real.text()).toBe(200);
    committedActionId = (await real.json()).action_id;
    await route.fulfill({
      status: 500,
      json: {
        detail: {
          code: "bulk-write-committed",
          message:
            "저장은 끝났지만 마무리 중 오류가 났습니다. 화면을 새로 고쳐 확인하세요. (오류 기록 crash-e2e-synthetic)",
          action_id: committedActionId,
        },
      },
    });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/v2/#token=e2e-token");
  await page.locator(`a.landing-case[href*="/case/${runId}/"]`).click();
  await page.locator('[data-stage="report"]').click();
  const checklist = page.getByTestId("report-checklist");
  await expect(checklist).toContainText("관련 있음 중 보고서 미포함3건");
  await page.getByTestId("report-include-relevant").click();
  await page.getByTestId("report-include-relevant-confirm").click();

  await expect(
    page
      .getByText(
        "관련 있음 3건을 보고서에 포함했습니다. 마무리 중 오류가 나 집계와 되돌리기를 다시 읽었습니다. (오류 기록 crash-e2e-synthetic)",
      )
      .first(),
  ).toBeVisible();
  expect(committedActionId).toMatch(/^[0-9a-f]{32}$/);
  await expect(page.getByText(/포함하지 못했습니다/)).toHaveCount(0);
  await expect(checklist).toContainText("관련 있음 중 보고서 미포함0건");
  const undo = page.getByTestId("report-include-relevant-undo");
  await expect(undo).toContainText("방금 포함한 3건 되돌리기");
  const [undone] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.url().endsWith(`/api/runs/${runId}/report-include-relevant/undo`) && response.ok(),
    ),
    undo.click(),
  ]);
  expect(JSON.parse(undone.request().postData() ?? "{}").action_id).toBe(committedActionId);
  await expect(checklist).toContainText("관련 있음 중 보고서 미포함3건");
  await expect(page.getByText("방금 포함한 3건을 보고서에서 다시 뺐습니다.").first()).toBeVisible();
});
