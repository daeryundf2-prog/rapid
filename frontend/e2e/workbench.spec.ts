import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Locator, type Page, test } from "@playwright/test";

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

// The status bar (F22, #121 review): with the server's 기록 이름 unset ("미지정") and set to a long
// name (RAPIDTRIAGE_REVIEWER, mocked through /api/whoami), in every colour mode.
const MODES = ["dark", "light", "hc-dark", "hc-light", "cvd", "dim"] as const;
const ACTORS = [null, "kim.minsu-analyst"] as const;

async function openTimeline(page: Page, actor: string | null, mode = "dark") {
  await page.route("**/api/whoami", (route) =>
    route.fulfill({ json: { actor, source: actor ? "env" : null, per_user_tokens: false } }),
  );
  await page.addInitScript((value) => window.localStorage.setItem("rapidtriage.v2.theme", value), mode);
  await page.goto(`/v2/#token=${TOKEN}`);
  await page.evaluate((run) => {
    window.location.hash = `#/case/${run}/timeline`;
  }, runId);
  await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
  return page.getByTestId("statusbar");
}

/**
 * The bar's items (the run cell, ContextHint with its divider, 기록 이름, zone, connection) as
 * boxes, and every visible leaf fact cut to its clipping ancestors: no two items overlap, no fact
 * spills out of its item (the run facts drew past their box at 721), and nothing — items, facts,
 * buttons, icons, the connection dot — leaves the bar, which clips sideways (#121 review).
 */
async function barProblems(bar: Locator, width: number): Promise<string[]> {
  const found = await bar.evaluate((el) => {
    const visible = (n: Element) => {
      const box = n.getBoundingClientRect();
      let [left, right] = [box.left, box.right];
      for (let p = n.parentElement; p && p !== el; p = p.parentElement) {
        if (getComputedStyle(p).overflowX === "visible") continue;
        const clip = p.getBoundingClientRect();
        [left, right] = [Math.max(left, clip.left), Math.min(right, clip.right)];
      }
      return { left, right, height: box.height };
    };
    const hidden = (n: Element) => {
      for (let p: Element | null = n; p && p !== el; p = p.parentElement) {
        if (getComputedStyle(p).clipPath !== "none") return true; // .visually-hidden text
      }
      return false;
    };
    const label = (n: Element) =>
      n.textContent?.trim() || n.getAttribute("aria-label") || n.getAttribute("class") || n.tagName;
    const items = [...el.children]
      .map((n, index) => {
        const { left, right, height } = n.getBoundingClientRect();
        return { index, text: label(n), left, right, height };
      })
      .filter((b) => b.right - b.left > 0 && b.height > 0);
    const leaves = [...el.querySelectorAll("span, button, a, time")]
      .filter((n) => n.childElementCount === 0 && n.textContent?.trim() && !hidden(n))
      .map((n) => {
        const item = [...el.children].findIndex((child) => child.contains(n));
        return { item, text: label(n), ...visible(n) };
      })
      .filter((b) => b.right - b.left > 0 && b.height > 0);
    // Text-less marks (the connection dot, icons) and whole controls must stay on the bar too.
    const marks = [...el.querySelectorAll(".status-dot, svg, button, a, select")]
      .filter((n) => !hidden(n))
      .map((n) => ({ text: label(n), ...n.getBoundingClientRect().toJSON() }))
      .filter((b) => b.width > 0 && b.height > 0);
    const { left, right } = el.getBoundingClientRect();
    return { bar: { left, right }, items, leaves, marks };
  });
  const within = (a: { left: number; right: number }, b: { left: number; right: number }) =>
    a.left >= b.left - 0.5 && a.right <= b.right + 0.5;
  const problems: string[] = [];
  for (const box of [...found.items, ...found.marks]) {
    if (!within(box, found.bar)) problems.push(`${width}: ${box.text} leaves the bar`);
  }
  for (const leaf of found.leaves) {
    if (!within(leaf, found.bar)) problems.push(`${width}: ${leaf.text} leaves the bar`);
    const item = found.items.find((b) => b.index === leaf.item);
    if (item && !within(leaf, item)) problems.push(`${width}: ${leaf.text} spills out of ${item.text}`);
  }
  for (const [list, label] of [
    [found.items, "item"],
    [found.leaves, "text"],
  ] as const) {
    list.forEach((a, i) => {
      for (const b of list.slice(i + 1)) {
        if (a.left < b.right - 0.5 && b.left < a.right - 0.5)
          problems.push(`${width}: ${label} ${a.text} × ${b.text}`);
      }
    });
  }
  return problems;
}

for (const actor of ACTORS) {
  for (const mode of MODES) {
    test(`status bar at 390, 721, 768 and 1280 (기록 이름 ${actor ?? "미지정"}, ${mode}): nothing overlaps or spills (F22)`, async ({
      page,
    }) => {
      const bar = await openTimeline(page, actor, mode);
      for (const width of [390, 721, 768, 1280]) {
        await page.setViewportSize({ width, height: 844 });
        await expect(bar.getByTestId("status-connection")).toHaveText("연결됨");
        await expect(bar.getByText("오류 0")).toBeVisible();
        // Measure with 기록 이름 drawn: the text on wide bars, the person button on phones.
        await expect(bar.getByTestId(width > 720 ? "status-actor" : "status-actor-trigger")).toBeVisible();
        expect(await barProblems(bar, width)).toEqual([]);
      }
    });
  }
}

// Every run state widens the run cell differently (elapsed time and 취소 while running, "서버
// 재시작" and 이어서 실행 after a restart, 재시도 after a failure, a written "연결 끊김"): the run's
// action, its status, 오류 n, 기록 이름, the zone and the connection state stay on the bar at every
// width; the lower-priority facts step aside first (#121 review P2).
const RUN_STATES = [
  "running",
  "stale",
  "interrupted",
  "cancelled",
  "failed",
  "completed",
  "offline",
] as const;
// The review's widths plus each fold step's narrowest and widest bar (481, 720/721, 1023/1024, 1279/1280).
const RUN_WIDTHS = [360, 390, 430, 480, 481, 600, 720, 721, 768, 800, 1023, 1024, 1279, 1280, 1440];

function mockRun(run: Record<string, unknown>, state: (typeof RUN_STATES)[number]): Record<string, unknown> {
  const now = Date.now();
  const plan = {
    plan_counts: { groups: 23, groups_done: 7, tasks: 36, completed: 19, running: 1 },
    current: [{ task: "evtx", label: "이벤트 로그", rows_so_far: 12340 }],
  };
  switch (state) {
    case "running":
    case "stale":
      return {
        ...run,
        status: "running",
        created_at: new Date(now - 3_725_000).toISOString(),
        progress: {
          status: "running",
          stage: "수집",
          error_count: 12,
          ...plan,
          heartbeat_at: new Date(state === "stale" ? now - 180_000 : now).toISOString(),
          stale: state === "stale",
        },
      };
    case "interrupted":
    case "offline":
      return { ...run, status: "interrupted", progress: { status: "interrupted", error_count: 0, ...plan } };
    case "cancelled":
      return { ...run, status: "cancelled", progress: null };
    case "failed":
      return {
        ...run,
        status: "failed",
        progress: { status: "failed", error_count: 3 },
        error: "provider crashed",
      };
    default:
      return run;
  }
}

for (const state of RUN_STATES) {
  test(`status bar, run state ${state}, 360–1440 px: the run action, 오류 n, 기록 이름, zone and connection stay on the bar (#121 P2)`, async ({
    page,
  }) => {
    let offline = false;
    await page.route("**/api/runs", async (route) => {
      if (offline) return route.fulfill({ status: 503, json: { error: "offline" } });
      const response = await route.fetch();
      const body = (await response.json()) as { runs: Array<Record<string, unknown>> };
      body.runs = body.runs.map((run) => (run.run_id === runId ? mockRun(run, state) : run));
      return route.fulfill({ response, json: body });
    });
    const bar = await openTimeline(page, "kim.minsu-analyst");
    const action = {
      running: "run-cancel",
      stale: "run-cancel",
      interrupted: "run-resume",
      offline: "run-resume",
      cancelled: "run-resume",
      failed: "run-retry",
    }[state as string];
    const errors = { running: "오류 12", stale: "오류 12", failed: "오류 3" }[state as string] ?? "오류 0";
    const badge = {
      running: "실행 중",
      stale: "실행 중",
      interrupted: "중단됨",
      offline: "중단됨",
      cancelled: "취소됨",
      failed: "실패",
    }[state as string];
    await expect(bar.getByText(errors, { exact: true })).toBeVisible();
    if (state === "offline") {
      offline = true;
      await expect(bar.getByTestId("status-connection")).toHaveText("연결 끊김", { timeout: 20_000 });
    }
    for (const width of RUN_WIDTHS) {
      await page.setViewportSize({ width, height: 844 });
      await expect(bar.getByTestId(width > 720 ? "status-actor" : "status-actor-trigger")).toBeVisible();
      if (action) await expect(bar.getByTestId(action)).toBeVisible();
      if (badge) await expect(bar.getByTestId("status-run")).toContainText(badge);
      if (state === "stale") await expect(bar.getByTestId("status-stale")).toBeVisible();
      await expect(bar.getByText(errors, { exact: true })).toBeVisible();
      const problems = await barProblems(bar, width);
      // 기록 이름 keeps its label and the start of the name on wide bars (it yields with "…", never
      // to a bare label).
      if (width > 720) {
        const [label = 0, name = 0] = await bar
          .getByTestId("status-actor")
          .evaluate((n) => [...n.children].map((child) => child.getBoundingClientRect().width));
        if (!(label > 40 && name >= 12)) problems.push(`${width}: 기록 이름 squeezed to ${label}+${name}px`);
      }
      // "연결 끊김" is written, not a bare red dot, even on the narrowest phone.
      if (state === "offline") {
        const written = await bar
          .getByTestId("status-connection")
          .evaluate((n) => getComputedStyle(n).clipPath === "none" && n.getBoundingClientRect().width > 20);
        if (!written) problems.push(`${width}: 연결 끊김 is not written`);
      }
      expect(problems).toEqual([]);
    }
  });
}

for (const actor of ACTORS) {
  test(`at 390 기록 이름 (${actor ?? "미지정"}) is a person button whose popover names it; menus open above the bar (#121 P3)`, async ({
    page,
  }) => {
    const bar = await openTimeline(page, actor);
    const text = `기록 이름 ${actor ?? "미지정"}`;
    await page.setViewportSize({ width: 1280, height: 844 });
    await expect(bar.getByTestId("status-actor")).toHaveText(text);
    await expect(bar.getByTestId("status-actor")).toHaveAttribute("title", new RegExp(`^${text}\\n`));
    await expect(bar.getByTestId("status-actor-trigger")).toBeHidden();

    await page.setViewportSize({ width: 390, height: 844 });
    await expect(bar.getByTestId("status-actor")).toBeHidden();
    const trigger = bar.getByRole("button", { name: text, exact: true });
    await expect(trigger).toBeVisible();
    await expect(trigger).toHaveAttribute("title", new RegExp(`^${text}\\n`));
    await expect(trigger).toHaveAttribute("aria-expanded", "false");

    // Painted, not cut off by the 28px bar: the point at the panel's centre belongs to it.
    const painted = (selector: string) =>
      page.locator(selector).evaluate((n) => {
        const b = n.getBoundingClientRect();
        const hit = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2);
        return hit !== null && n.contains(hit);
      });

    // Keyboard: Enter on the focused button opens the popover, Esc closes it and returns focus.
    await trigger.focus();
    await page.keyboard.press("Enter");
    const popover = page.getByRole("dialog", { name: text });
    await expect(popover).toBeVisible();
    await expect(trigger).toHaveAttribute("aria-expanded", "true");
    await expect(popover.getByTestId("status-actor-name")).toHaveText(actor ?? "미지정");
    await expect(popover).toContainText(actor ? "RAPIDTRIAGE_REVIEWER" : "local-user");
    expect(await painted(".status-actor-popover")).toBe(true);
    await page.keyboard.press("Escape");
    await expect(popover).toBeHidden();
    await expect(trigger).toBeFocused();
    await page.keyboard.press("Space");
    await expect(popover).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(popover).toBeHidden();

    // The zone menu next to it opens above the bar too.
    await bar.getByTestId("status-tz-menu").getByRole("button").click();
    await expect(page.getByRole("menu")).toBeVisible();
    expect(await painted('[data-testid="status-tz-menu"] [role="menu"]')).toBe(true);
    await page.keyboard.press("Escape");
  });
}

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
