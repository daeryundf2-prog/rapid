import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";

/* WHY: the 보고 page's cost grows with the case's review marks, not with the 200 rows it previews.
   Opt-in (RAPIDTRIAGE_E2E_SCALE=1). The marks are written into the case SQLite by seed_review_marks.py, not the API. */
const MARKS = 50_000;
const INCLUDED = 10_000;
const headers = { "X-RapidTriage-Token": "e2e-token" };

test.skip(process.env.RAPIDTRIAGE_E2E_SCALE !== "1", "set RAPIDTRIAGE_E2E_SCALE=1 to measure");
/* WHY: the run fails when the bulk verdict include has no count confirmation, no one-click undo, or no undo after a
   reload. RAPIDTRIAGE_E2E_SCALE_MEASURE_ONLY=1 only times an older build (BEFORE) that lacks those steps. */
const MEASURE_ONLY = process.env.RAPIDTRIAGE_E2E_SCALE_MEASURE_ONLY === "1";

test("report page with 50,000 review marks: time to checklist and 200-row preview", async ({
  page,
  request,
}, info) => {
  test.setTimeout(900_000);
  const seed = await request.post("/api/sample-case/run", {
    headers,
    data: { output_dir: info.outputPath("sample"), read_only: true },
  });
  expect(seed.status()).toBe(201);
  const runId: string = (await seed.json()).run.run_id;
  const ensured = await request.post(`/api/runs/${runId}/case-db/ensure`, { headers, data: {} });
  expect(ensured.ok(), await ensured.text()).toBe(true);
  const { database, case_id } = await ensured.json();
  const script = fileURLToPath(new URL("./seed_review_marks.py", import.meta.url));
  const seeded = spawnSync(
    process.env.RAPIDTRIAGE_PYTHON || "python3",
    [script, database, case_id, "--count", String(MARKS), "--included", String(INCLUDED)],
    { encoding: "utf8" },
  );
  expect(seeded.status, seeded.stderr).toBe(0);

  const api = async (path: string) => {
    const started = performance.now();
    const response = await request.get(path, { headers, timeout: 300_000 });
    const body = await response.body();
    return {
      path: path.split("?")[0],
      status: response.status(),
      ms: performance.now() - started,
      bytes: body.length,
    };
  };
  const server = [
    await api(`/api/runs/${runId}/review-map?limit=50000`),
    await api(`/api/runs/${runId}/case`),
    await api(`/api/runs/${runId}/report-summary`),
  ];
  console.log(JSON.stringify({ flow: "report-scale-api", marks: MARKS, included: INCLUDED, server }));

  await page.setViewportSize({ width: 1440, height: 900 });
  for (let attempt = 1; attempt <= 3; attempt++) {
    const transferred: Record<string, number> = {};
    page.on("response", async (response) => {
      const path = new URL(response.url()).pathname;
      if (!path.startsWith(`/api/runs/${runId}/`)) return;
      const name = path.slice(`/api/runs/${runId}/`.length);
      try {
        transferred[name] = (transferred[name] ?? 0) + (await response.body()).length;
      } catch {
        // WHY: a response without a body (redirect, aborted) adds no bytes.
      }
    });
    await page.goto("/v2/#token=e2e-token");
    await page.locator(`a.landing-case[href*="/case/${runId}/"]`).click();
    await expect(page.locator('[data-stage="report"]')).toBeVisible();
    const started = performance.now();
    await page.locator('[data-stage="report"]').click();
    const checklist = page.getByTestId("report-checklist");
    await expect(checklist).toContainText(`보고서 포함${INCLUDED.toLocaleString("ko-KR")}건`, {
      timeout: 300_000,
    });
    await expect(page.getByTestId("report-preview").locator("tbody tr")).toHaveCount(200, {
      timeout: 300_000,
    });
    const readyMs = performance.now() - started;
    await expect(checklist).toContainText(
      `관련 있음 중 보고서 미포함${(MARKS - INCLUDED).toLocaleString("ko-KR")}건`,
    );
    console.log(JSON.stringify({ flow: "report-scale-page", attempt, readyMs, transferred }));
    page.removeAllListeners("response");
  }

  // WHY: the review board lists every verdict mark; its cost is the full mark load the 보고 page avoids.
  const boardBytes: Record<string, number> = {};
  page.on("response", async (response) => {
    const path = new URL(response.url()).pathname;
    if (!path.startsWith(`/api/runs/${runId}/review-map`)) return;
    try {
      boardBytes.requests = (boardBytes.requests ?? 0) + 1;
      boardBytes.bytes = (boardBytes.bytes ?? 0) + (await response.body()).length;
    } catch {
      // WHY: a response without a body (redirect, aborted) adds no bytes.
    }
  });
  await page.goto("/v2/#token=e2e-token");
  const boardStarted = performance.now();
  await page.evaluate((hash) => {
    window.location.hash = hash;
  }, `#/case/${runId}/review/board`);
  const grid = page.locator('[role="grid"][aria-label="검토 보드 목록"]');
  await expect
    .poll(async () => Number((await grid.getAttribute("aria-rowcount")) ?? -1), { timeout: 300_000 })
    .toBeGreaterThan(MARKS);
  const boardMs = performance.now() - boardStarted;
  console.log(JSON.stringify({ flow: "report-scale-board", boardMs, ...boardBytes }));
  page.removeAllListeners("response");

  // WHY: '관련 있음 N건 보고서에 포함' changes the case's verdict marks, so it is measured once per run.
  await page.goto("/v2/#token=e2e-token");
  await page.locator(`a.landing-case[href*="/case/${runId}/"]`).click();
  await page.locator('[data-stage="report"]').click();
  const checklist = page.getByTestId("report-checklist");
  await expect(checklist).toContainText(`보고서 포함${INCLUDED.toLocaleString("ko-KR")}건`, {
    timeout: 300_000,
  });
  let includeStarted = performance.now();
  await page.getByTestId("report-include-relevant").click();
  const confirm = page.getByTestId("report-include-relevant-confirm");
  const confirmShown = await confirm.waitFor({ state: "visible", timeout: 10_000 }).then(
    () => true,
    () => false,
  );
  expect(confirmShown || MEASURE_ONLY, "the bulk include asks with its count before writing").toBe(true);
  if (confirmShown) {
    includeStarted = performance.now();
    await confirm.click();
  }
  await expect(checklist).toContainText(`보고서 포함${MARKS.toLocaleString("ko-KR")}건`, {
    timeout: 600_000,
  });
  await expect(checklist).toContainText("관련 있음 중 보고서 미포함0건");
  const includeMs = performance.now() - includeStarted;
  console.log(JSON.stringify({ flow: "report-scale-include", included: MARKS - INCLUDED, includeMs }));

  // WHY: the one-click undo takes the 40,000 report flags back out, verdicts untouched; a reload keeps it offered.
  const undo = page.getByTestId("report-include-relevant-undo");
  if (!MEASURE_ONLY) {
    await expect(undo).toBeVisible();
    await page.reload();
    await page.goto("/v2/#token=e2e-token");
    await page.locator(`a.landing-case[href*="/case/${runId}/"]`).click();
    await page.locator('[data-stage="report"]').click();
    await expect(checklist).toContainText(`보고서 포함${MARKS.toLocaleString("ko-KR")}건`, {
      timeout: 300_000,
    });
    await expect(undo).toBeVisible({ timeout: 60_000 });
    await expect(undo).toContainText(`${(MARKS - INCLUDED).toLocaleString("ko-KR")}건 되돌리기`);
  }
  if (!MEASURE_ONLY || (await undo.isVisible())) {
    const undoStarted = performance.now();
    await undo.click();
    await expect(checklist).toContainText(`보고서 포함${INCLUDED.toLocaleString("ko-KR")}건`, {
      timeout: 600_000,
    });
    await expect(checklist).toContainText(
      `관련 있음 중 보고서 미포함${(MARKS - INCLUDED).toLocaleString("ko-KR")}건`,
    );
    const undoMs = performance.now() - undoStarted;
    console.log(JSON.stringify({ flow: "report-scale-undo", undone: MARKS - INCLUDED, undoMs }));
  }
});
