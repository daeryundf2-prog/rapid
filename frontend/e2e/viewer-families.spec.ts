import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Locator, type Page, test } from "@playwright/test";

// viewer-families (docs/plans/viewer-families-2026-10-15.md §4): 조건 줄 + panel keyboard (Q-F1/Q-F2),
// the viewer window (Q-F3/Q-F4), catalogue family columns (Q-F5), 특이사항 filter (Q-F9) and the
// hidden empty families (Q-F12), against the sample case of the e2e server.
const TOKEN = "e2e-token";
const HEADERS = { "X-RapidTriage-Token": TOKEN };

let runId = "";

test.use({ viewport: { width: 1440, height: 900 } });

test.beforeAll(async ({ request }) => {
  const outputDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-families-"));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: outputDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  const body = (await response.json()) as { run?: { run_id?: string } };
  runId = body.run?.run_id ?? "";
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

test("Q-F1: one 조건 line ≤32px; F opens the panel, Esc closes it and focus returns", async ({ page }) => {
  await open(page, `#/case/${runId}/explore/files`);
  const line = page.locator(".filter-row").first();
  await expect(line).toBeVisible();
  const box = await line.boundingBox();
  expect(box?.height ?? 99).toBeLessThanOrEqual(32);
  // No condition: no chips.
  await expect(page.getByRole("list", { name: "적용된 조건" })).toHaveCount(0);
  // F from the grid (not a text field) opens the panel on its heading.
  await page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first().click();
  await page.keyboard.press("f");
  const panel = page.getByRole("dialog", { name: "조건" });
  await expect(panel).toBeVisible();
  await expect(panel.getByRole("heading", { name: "조건" })).toBeFocused();
  // 열 구성 / 밀도 live inside the panel.
  await expect(panel.getByRole("combobox", { name: "열 구성" })).toBeVisible();
  await expect(panel.getByRole("combobox", { name: "밀도" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await expect(page.getByTestId("filter-popover-button")).toBeFocused();
});

test("enter a case-local time by keyboard and reopen its UTC filter", async ({ page }) => {
  await open(page, `#/case/${runId}/explore/files?tz=Asia%2FSeoul`);
  const trigger = page.getByTestId("filter-popover-button");
  await trigger.click();
  const start = page.getByRole("textbox", { name: "시작 시각" });
  await start.pressSequentially("2025-05-30 02:15");
  await start.press("Tab");
  await expect(page).toHaveURL(/from=2025-05-29T17%3A15Z/);
  await page.keyboard.press("Escape");
  await trigger.click();
  await expect(start).toHaveValue("2025-05-30 02:15");
});

test("Q-F2: conditions survive a reload as chips (URL unchanged); chip × refetches at once", async ({
  page,
}) => {
  await open(page, `#/case/${runId}/explore/artifacts?types=browser-history&path=Chrome`);
  const chips = page.getByRole("list", { name: "적용된 조건" });
  await expect(chips.getByRole("listitem")).toHaveCount(2);
  const before = page.url();
  await page.reload();
  await expect(chips.getByRole("listitem")).toHaveCount(2);
  expect(page.url()).toBe(before);
  const refetch = page.waitForRequest(
    (req) => req.url().includes("/artifacts") && !req.url().includes("path_contains"),
  );
  await page.getByRole("button", { name: /^경로 Chrome 조건 제거$/ }).click();
  await refetch;
  await expect(chips.getByRole("listitem")).toHaveCount(1);
  expect(page.url()).not.toContain("path=");
});

test("Q-F3/Q-F4: Ctrl+Shift+V opens the viewer window; it follows J/K; closing it brings the pane back", async ({
  page,
  context,
}) => {
  await open(page, `#/case/${runId}/explore/files`);
  const first = page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first();
  await first.click();
  await expect(page.getByRole("region", { name: "원본 뷰어" })).toBeVisible();
  // A popup gets a copy of the opener's sessionStorage: move the main window's token to
  // localStorage (still signed in) so the viewer window's copy has none — its sessionStorage token
  // can then only come from the main window's postMessage (#14).
  await page.evaluate((token) => {
    window.localStorage.setItem("rapidtriage.authToken", token);
    window.sessionStorage.removeItem("rapidtriage.authToken");
  }, TOKEN);
  const popupPromise = context.waitForEvent("page");
  await page.keyboard.press("Control+Shift+V");
  const popup = await popupPromise;
  await popup.waitForLoadState();
  // Same bundle, popout mode, no token or route in its URL.
  expect(popup.url()).toMatch(/\/v2\/\?popout=viewer&host=[0-9a-f]{16}$/);
  expect(popup.url()).not.toContain("token");
  await expect(popup.getByTestId("popout-shell")).toBeVisible();
  await expect(popup.getByRole("region", { name: "원본 뷰어" })).toBeVisible();
  await expect(popup).toHaveTitle(/^뷰어 — .+/);
  const firstTitle = await popup.title();
  // The main pane is a rail that says where the viewer is.
  await expect(page.getByTestId("viewer-popout-rail")).toBeVisible();
  await expect(page.getByRole("button", { name: /창으로 보는 중 · 되돌리기/ })).toBeVisible();
  // J in the main grid → the window follows quickly.
  await first.focus();
  const started = Date.now();
  await page.keyboard.press("j");
  await expect(popup).not.toHaveTitle(firstTitle, { timeout: 2000 });
  const elapsed = Date.now() - started;
  test.info().annotations.push({ type: "popout-follow-ms", description: String(elapsed) });
  // R inside the window marks the same row in the main window (its grid shows the verdict).
  await popup.locator("body").press("r");
  await expect(page.locator('[role="grid"] [role="row"][aria-rowindex="3"]').first()).toHaveAttribute(
    "aria-description",
    "검토 표시: 관련 있음",
    { timeout: 5000 },
  );
  // The mark's toast (bottom-right) keeps clear of the rail: over the rail's foot a toast took the
  // click meant for 되돌리기, and an error toast stays there until it is closed.
  await expect(page.getByTestId("toast").first()).toBeVisible();
  await page.getByTestId("viewer-popout-return").click({ trial: true, timeout: 2000 });
  // The token reached the window by postMessage (its sessionStorage copy had none), never the URL.
  const stored = await popup.evaluate(() => window.sessionStorage.getItem("rapidtriage.authToken"));
  expect(stored).toBe(TOKEN);
  // A route link inside the window opens in the main window; the window's own URL is untouched (#1).
  const popupUrl = popup.url();
  await popup.evaluate((run) => {
    const link = document.createElement("a");
    link.href = `#/case/${run}/explore/artifacts/browser`;
    link.textContent = "원본 아티팩트 행으로 이동";
    document.getElementById("viewer")?.appendChild(link);
    link.click();
    link.remove();
  }, runId);
  await expect(page).toHaveURL(new RegExp(`#/case/${runId}/explore/artifacts/browser`));
  expect(popup.url()).toBe(popupUrl);
  // Closing the window: the main pane comes back.
  await popup.close();
  await expect(page.getByTestId("viewer-popout-rail")).toHaveCount(0, { timeout: 5000 });
  // The link opened a list with no row selected: the pane is back as its ordinary rail.
  await expect(page.getByTestId("viewer-rail")).toBeVisible();
});

test("Enter while the viewer is in its window leaves the grid focused when that window closes", async ({
  page,
  context,
}) => {
  await open(page, `#/case/${runId}/explore/files`);
  const row = (index: number) => page.locator(`[role="grid"] [data-row-key="files:/candidates/${index}"]`);
  await row(1).click();
  await expect(page.getByRole("region", { name: "원본 뷰어" })).toBeVisible();
  await page.evaluate((token) => {
    window.localStorage.setItem("rapidtriage.authToken", token);
    window.sessionStorage.removeItem("rapidtriage.authToken");
  }, TOKEN);
  const popupPromise = context.waitForEvent("page");
  await page.keyboard.press("Control+Shift+V");
  const popup = await popupPromise;
  await expect(popup.getByRole("region", { name: "원본 뷰어" })).toBeVisible();
  await expect(page.getByTestId("viewer-popout-rail")).toBeVisible();
  await row(2).click();
  await row(2).focus();
  await page.keyboard.press("Enter");
  await expect(popup.locator(".viewer-title")).toContainText("web-activity");
  await row(3).click();
  await row(3).focus();
  await popup.close();
  await expect(page.getByTestId("viewer-popout-rail")).toHaveCount(0, { timeout: 5000 });
  // The pane's viewer mounts again and loads row 3; an Enter made for the window must not pull
  // focus into it once its content is in.
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  await expect(viewer.getByRole("tabpanel")).toBeVisible();
  await expect(viewer.locator(".skeleton")).toHaveCount(0);
  await page.waitForTimeout(1000);
  await expect(row(3)).toBeFocused();
});

test("Q-F5: a catalogue family lays out its core columns in catalogue order", async ({ page, request }) => {
  const meta = await request.get("/api/meta/families", { headers: HEADERS });
  test.skip(!meta.ok(), "server has no /api/meta/families yet");
  const catalog = (await meta.json()) as {
    families: Array<{ id: string; kinds?: string[]; core_columns: Array<{ label: string }> }>;
  };
  const browser = catalog.families.filter((family) => family.kinds?.includes("browser"));
  test.skip(browser.length !== 1, "catalogue does not claim the browser kind exactly once");
  await open(page, `#/case/${runId}/explore/artifacts/browser`);
  await expect(page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first()).toBeVisible();
  const headers = await page.getByRole("columnheader").allInnerTexts();
  const labels = (browser[0]?.core_columns ?? []).map((column) => column.label);
  const shown = labels.filter((label) => headers.some((header) => header.trim().startsWith(label)));
  // Responsive hiding may drop empty core columns; the shown ones keep catalogue order.
  expect(shown.length).toBeGreaterThan(0);
  const order = shown.map((label) => headers.findIndex((header) => header.trim().startsWith(label)));
  expect([...order].sort((a, b) => a - b)).toEqual(order);
  await expect(page.getByRole("columnheader", { name: /항목/ })).toBeVisible();
});

test("Q-F9: flag_grade=B goes to the server; the grid total equals the tree's B 등급 이상 count", async ({
  page,
  request,
}) => {
  const tree = await request.get(`/api/runs/${runId}/tree`, { headers: HEADERS });
  const flags = ((await tree.json()) as { flags?: { by_grade?: Record<string, number> } }).flags;
  test.skip(!flags, "server has no 특이사항 summary in /tree");
  const expected = (flags?.by_grade?.A ?? 0) + (flags?.by_grade?.B ?? 0);
  const sent = page.waitForRequest((req) => /\/artifacts\?.*flag_grade=B/.test(req.url()));
  await open(page, `#/case/${runId}/explore/artifacts?flag_grade=B`);
  await sent;
  await expect(page.getByTestId("grid-footer-total")).toHaveText(`총 ${expected.toLocaleString("ko-KR")}건`);
  // Every loaded row carries an A or B flag.
  const cells = await page
    .locator('[role="grid"] [role="row"][data-index] [data-col="flags"] button')
    .evaluateAll((els) => els.map((el) => el.getAttribute("aria-label") ?? ""));
  for (const name of cells) expect(name).toMatch(/특이사항 (A|B) /);
  // The tree's B node (shown when not empty) names the same count.
  if (expected > 0) {
    await expect(
      page.getByRole("treeitem", { name: new RegExp(`^B 등급 이상, ${expected.toLocaleString("ko-KR")}건`) }),
    ).toHaveCount(1);
  }
  await page.evaluate((run) => {
    window.location.hash = `#/case/${run}/explore/artifacts?flag_grade=A`;
  }, runId);
  await expect(page.getByRole("button", { name: "특이사항 A 이상 조건 제거" })).toBeVisible();
  // The panel shows the grade choice pressed.
  await page.getByTestId("filter-popover-button").click();
  const panel = page.getByRole("dialog", { name: "조건" });
  await expect(
    panel.getByRole("group", { name: "특이사항" }).getByRole("button", { name: "A", exact: true }),
  ).toHaveAttribute("aria-pressed", "true");
});

test("Q-F12: empty families are hidden; the toggle's n matches; the choice survives a reload", async ({
  page,
}) => {
  await open(page, `#/case/${runId}/explore/files`);
  const tree = page.getByRole("tree", { name: "케이스 탐색 트리" });
  await expect(tree).toBeVisible();
  const toggle = page.getByTestId("tree-empty-toggle");
  await expect(toggle).toHaveText(/^결과 없는 계열 \d+개 표시$/);
  await expect(toggle).toHaveAttribute("aria-pressed", "false");
  const n = Number(/(\d+)개/.exec((await toggle.textContent()) ?? "")?.[1]);
  expect(n).toBeGreaterThan(0);
  await expect(tree.locator("[data-hidden-empty]")).toHaveCount(0);
  const sources = tree.getByRole("treeitem", { name: /^출처별로 보기/ });
  if ((await sources.getAttribute("aria-expanded")) === "false") await sources.click();
  const before = await tree.getByRole("treeitem").count();
  await page.locator("body").press("t");
  await expect(toggle).toHaveAttribute("aria-pressed", "true");
  await expect(toggle).toHaveText(`결과 없는 계열 ${n}개 숨김`);
  expect(await tree.getByRole("treeitem").count()).toBeGreaterThan(before);
  await page.reload();
  await expect(page.getByTestId("tree-empty-toggle")).toHaveAttribute("aria-pressed", "true");
  // Hidden again with the button; a tree search still finds a hidden family.
  await page.getByTestId("tree-empty-toggle").click();
  await expect(tree.locator("[data-hidden-empty]")).toHaveCount(0);
  const hiddenName = "위치·여행";
  await page.getByRole("searchbox", { name: "왼쪽 패널에서 찾기" }).fill("위치");
  await expect(tree.getByRole("treeitem", { name: new RegExp(`^${hiddenName}`) })).toBeVisible();
});

test("Q-F13: every artifact = summary columns with label-above-value cells; one family = catalogue columns", async ({
  page,
}) => {
  await open(page, `#/case/${runId}/explore/artifacts`);
  await expect(page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first()).toBeVisible();
  await expect(page.getByRole("columnheader", { name: /주요 세부 정보/ })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: /날짜 및 시각/ })).toBeVisible();
  const cell = page.locator('[role="grid"] [data-col="sum:time"] .sum-cell').first();
  await expect(cell.locator(".sum-label")).not.toHaveText("");
  await expect(cell.locator(".sum-value")).not.toHaveText("");
  // Every header keeps its full name as the tooltip.
  const titles = await page
    .locator('[role="columnheader"] .grid-sort')
    .evaluateAll((els) =>
      els.map(
        (el) =>
          el.getAttribute("title") ??
          el.closest("[data-disabled-reason]")?.getAttribute("data-disabled-reason"),
      ),
    );
  expect(titles.every((t) => Boolean(t))).toBe(true);
  await page.evaluate((h) => {
    window.location.hash = h;
  }, `#/case/${runId}/explore/artifacts/browser`);
  await expect(page.getByRole("columnheader", { name: /주요 세부 정보/ })).toHaveCount(0);
});

/** The verdict shape in the row's fixed select-column slot (F2), or null when the row has none. */
function rowVerdict(row: Locator): Promise<string | null> {
  return row.evaluate(
    (el) => el.querySelector(".grid-cell-select .grid-verdict svg")?.getAttribute("data-verdict") ?? null,
  );
}

test("Q-F14/Q-F15: R/X/B marks show one verdict glyph each, never a row tint; the meta tail lists seven facts", async ({
  page,
}) => {
  await open(page, `#/case/${runId}/explore/files`);
  const row = page.locator('[role="grid"] [role="row"][aria-rowindex="2"]').first();
  // The pane background a row keeps whatever its verdict (F2: no review tint): the first opaque
  // background behind the grid (light-surfaced modes paint the working pane white, review #23).
  const pageBg = await page.evaluate(() => {
    for (
      let el: Element | null = document.querySelector('[data-testid="grid-region"]');
      el;
      el = el.parentElement
    ) {
      const bg = getComputedStyle(el).backgroundColor;
      if (bg !== "rgba(0, 0, 0, 0)" && bg !== "transparent") return bg;
    }
    return getComputedStyle(document.body).backgroundColor;
  });
  // B on an unmarked row (other specs mark rows of this run, and a review status wins over the
  // 북마크 tag): a 북마크 glyph and its accessible name. Pinned by its key: once marked it no
  // longer matches :not([data-mark]).
  const unmarked = page
    .locator(
      '[role="grid"] [role="row"][aria-rowindex]:not([aria-rowindex="1"]):not([aria-rowindex="2"]):not([data-mark])',
    )
    .first();
  await expect(unmarked).toBeVisible();
  const otherKey = await unmarked.getAttribute("data-row-key");
  const other = page.locator(`[role="grid"] [role="row"][data-row-key="${otherKey}"]`);
  await other.click();
  await other.focus();
  // A click moves the cursor only (F3): the row's checkbox stays clear.
  await expect(other.getByRole("checkbox")).not.toBeChecked();
  await page.keyboard.press("b");
  await expect(other).toHaveAttribute("data-mark", "bookmark");
  await expect(other).toHaveAttribute("aria-description", "검토 표시: 북마크");
  await expect.poll(() => rowVerdict(other)).toBe("bookmark");
  // R then X on one row: one mark at a time, its glyph follows the mark; the background stays.
  await row.click();
  await row.focus();
  await page.keyboard.press("r");
  await expect(row).toHaveAttribute("data-mark", "relevant");
  // A verdict moves the list to the next row (판정 후 이동: 다음 행, F17); K comes back to judge it again.
  await page.keyboard.press("k");
  await expect(row).toHaveAttribute("aria-description", "검토 표시: 관련 있음");
  await expect.poll(() => rowVerdict(row)).toBe("relevant");
  await page.keyboard.press("x");
  await expect(row).toHaveAttribute("data-mark", "excluded");
  await page.keyboard.press("k");
  await expect(row).toHaveAttribute("aria-description", "검토 표시: 제외");
  await expect.poll(() => rowVerdict(row)).toBe("excluded");
  await page.mouse.move(0, 0);
  expect(await row.evaluate((el) => getComputedStyle(el).backgroundColor)).toBe(pageBg);
  await expect(row.locator(".grid-row-stripe")).toHaveCount(0);
  // Meta tail.
  await page.keyboard.press("Enter");
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  await viewer.getByRole("tab", { name: /메타/ }).click();
  const tail = viewer.getByTestId("evidence-info");
  // Facts without a value fold into "값 없음 n/7" (#138); expanding it shows all seven, each with
  // its value or the reason it has none.
  await expect(tail.getByRole("term").first()).toBeVisible();
  const empty = tail.getByTestId("evidence-info-empty");
  if (await empty.count()) await empty.locator("summary").click();
  await expect
    .poll(async () => (await tail.getByRole("term").allInnerTexts()).map((t) => t.trim()).sort())
    .toEqual(["소스", "복구 방법", "삭제된 출처", "위치", "증거 번호", "파서 버전", "원본 행"].sort());
  for (const dd of await tail.getByRole("definition").allInnerTexts()) expect(dd.trim()).not.toBe("—");
});

test("a cold viewer deep link restores the selected file and metadata panel", async ({ page }) => {
  await page.addInitScript((token) => sessionStorage.setItem("rapidtriage.authToken", token), TOKEN);
  const row = encodeURIComponent("files||/candidates/0||");
  await page.goto(`/v2/#/case/${runId}/explore/files?row=${row}&mode=meta`);
  await expect(page.locator('[data-row-key="files:/candidates/0"]')).toHaveAttribute("tabindex", "0");
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  await expect(viewer.getByRole("tab", { name: "메타" })).toHaveAttribute("aria-selected", "true");
  await expect(viewer.getByRole("tabpanel").locator(".meta-view")).toBeVisible();
  await expect(page).toHaveURL(/row=files%7C%7C%2Fcandidates%2F0%7C%7C(&|$)/i);
});

test("opening the same artifact index after re-import shows the replacement record", async ({
  page,
}, info) => {
  const folder = info.outputPath("synthetic-run");
  mkdirSync(folder, { recursive: true });
  const artifacts = join(folder, "artifacts_browser.json");
  const records = join(folder, "records.jsonl");
  writeFileSync(
    join(folder, "rapidtriage-run-summary.json"),
    JSON.stringify({
      profile_version: "rapidtriage-run-summary-v1",
      output_dir: folder,
      outputs: { artifacts_browser: artifacts },
    }),
  );

  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  for (const count of [1, 2]) {
    if (count === 2) {
      await page.getByRole("navigation", { name: "작업 단계" }).getByRole("button", { name: "접수" }).click();
    }
    const rows = Array.from({ length: count }, (_, index) => ({
      artifact_type: "browser-visit",
      details: { title: `visit-${count}-${index}`, profile: { marker: `full-detail-${count}-${index}` } },
    }));
    writeFileSync(records, rows.map((row) => JSON.stringify(row)).join("\n"));
    writeFileSync(
      artifacts,
      JSON.stringify({ artifacts: [], records_file: "records.jsonl", record_count: count }),
    );

    await page.getByTestId("palette-button").click();
    await page.getByRole("combobox", { name: "명령 또는 검색어" }).fill("불러오기");
    await page.getByTestId("palette-case.import").click();
    const dialog = page.getByRole("dialog", { name: "불러오기" });
    await dialog.getByLabel("완료된 처리 작업의 출력 폴더").fill(folder);
    await dialog.getByRole("button", { name: "불러오기" }).click();
    await expect(dialog).toBeHidden();
    if (count === 1) await page.getByRole("button", { name: "아티팩트 계열별 행 수", exact: true }).click();
    await page.getByRole("button", { name: `브라우저 방문 ${count}행 열기` }).click();

    const row = page.locator('[data-row-key="artifacts:browser:/artifacts/0"]');
    await expect(row).toContainText(`visit-${count}-0`);
    await row.click();
    await row.press("Enter");
    const viewer = page.getByRole("region", { name: "원본 뷰어" });
    await viewer.getByRole("tab", { name: /메타/ }).click();
    await expect(viewer.getByText(`full-detail-${count}-0`, { exact: true })).toBeVisible();
  }
});

test("the view shortcut opens cards while their chunk is loading", async ({ page }) => {
  const cardModule = /\/(?:assets\/CardView-[^/]+\.js|src\/features\/views\/CardView\.tsx)(?:\?.*)?$/;
  let release!: () => void;
  const waiting = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route(cardModule, async (route) => {
    await waiting;
    await route.continue();
  });
  try {
    await open(page, `#/case/${runId}/explore/files`);
    await expect(page.getByRole("button", { name: "행(카드) 보기" })).toBeVisible();
    const request = page.waitForRequest(cardModule);
    await page.keyboard.press("Alt+Shift+5");
    await request;
    await expect(page).toHaveURL(/view=cards/);
    await expect(page.locator(".view-switch-body .skeleton")).toBeVisible();
    // Another shortcut must still work before the module arrives.
    await page.keyboard.press("Alt+Shift+1");
    await expect(page.getByTestId("grid-region")).toBeVisible();
    await page.keyboard.press("Alt+Shift+5");
  } finally {
    release();
  }
  await expect(page.getByTestId("card-list").getByRole("listitem").first()).toBeVisible();
});
