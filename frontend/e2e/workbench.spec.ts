import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";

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
        // The bar's items (ContextHint with its divider, 기록 이름, zone, connection) as boxes, and every
        // visible leaf fact cut to its clipping ancestors: no two items overlap, no fact spills out
        // of its item (the run facts drew past their box at 721), none leaves the bar.
        const found = await bar.evaluate((el) => {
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
          const items = [...el.children]
            .map((n, index) => {
              const { left, right, height } = n.getBoundingClientRect();
              return { index, text: n.textContent?.trim() || n.className, left, right, height };
            })
            .filter((b) => b.right - b.left > 0 && b.height > 0);
          const leaves = [...el.querySelectorAll<HTMLElement>("span, button, a, time")]
            .filter((n) => n.childElementCount === 0 && n.textContent?.trim())
            .filter((n) => getComputedStyle(n).clipPath === "none") // .visually-hidden text
            .map((n) => {
              const item = [...el.children].findIndex((child) => child.contains(n));
              return { item, text: n.textContent?.trim() ?? "", ...visible(n) };
            })
            .filter((b) => b.right - b.left > 0 && b.height > 0);
          const { left, right } = el.getBoundingClientRect();
          return { bar: { left, right }, items, leaves };
        });
        const within = (a: { left: number; right: number }, b: { left: number; right: number }) =>
          a.left >= b.left - 0.5 && a.right <= b.right + 0.5;
        const problems: string[] = [];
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
        expect(problems).toEqual([]);
      }
    });
  }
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
