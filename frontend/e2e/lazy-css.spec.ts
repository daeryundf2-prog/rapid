import { expect, type Locator, test } from "@playwright/test";
import { loadRoute, runSampleCase } from "./helpers";

// Lazily loaded chunks add their CSS after the entry stylesheet, so a rule must not depend on
// stylesheet order. These computed styles are the ones of the single-stylesheet console (main
// before code-splitting, light theme, 1440×900); each element sits where a lazy chunk's rule
// meets an entry rule of equal specificity.
const PROPS = [
  "font-family",
  "font-size",
  "background-color",
  "border-top-width",
  "border-top-color",
  "padding-left",
  "width",
  "height",
  "position",
] as const;

let runId = "";

test.use({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });

test.beforeAll(async ({ request }) => {
  ({ runId } = await runSampleCase(request, "rt-v2-e2e-lazy-css-"));
});

async function styleOf(locator: Locator, props: readonly string[]): Promise<Record<string, string>> {
  // Cold chunks under a loaded multi-worker run can take longer than the default 5 s.
  await expect(locator).toBeVisible({ timeout: 15_000 });
  return locator.evaluate((el, names) => {
    const style = getComputedStyle(el);
    return Object.fromEntries(names.map((name) => [name, style.getPropertyValue(name)]));
  }, props);
}

const pick = (style: Record<string, string>, names: readonly string[]) =>
  Object.fromEntries(names.map((name) => [name, style[name]]));

test("meta view: path buttons and hashes stay monospace at the surrounding size", async ({ page }) => {
  const row = encodeURIComponent("files||/candidates/2||");
  await loadRoute(page, `#/case/${runId}/explore/files?row=${row}&mode=meta`);
  const panel = page.locator("#viewer-panel-meta");
  const pathButton = panel.locator("button.viewer-button.mono").first();
  const button = await styleOf(pathButton, PROPS);
  expect(button["font-family"]).toMatch(/^"?JetBrains Mono/);
  expect(pick(button, ["font-size", "background-color", "border-top-width"])).toEqual({
    "font-size": "14px",
    "background-color": "rgb(234, 238, 243)",
    "border-top-width": "1px",
  });
  const hash = await styleOf(panel.locator(".meta-hash-text").first(), PROPS);
  expect(hash["font-family"]).toMatch(/^"?JetBrains Mono/);
  expect(hash["font-size"]).toBe("14px");
});

test("timeline strip: ‹ › stay borderless 32px icon buttons", async ({ page }) => {
  await loadRoute(page, `#/case/${runId}/explore/timeline`);
  const buttons = page.locator(".tl-strip-actions > button.grid-btn.icon-btn");
  await expect(buttons).toHaveCount(2);
  for (const button of await buttons.all()) {
    expect(pick(await styleOf(button, PROPS), PROPS.slice(2, 8))).toEqual({
      "background-color": "rgba(0, 0, 0, 0)",
      "border-top-width": "1px",
      "border-top-color": "rgba(0, 0, 0, 0)",
      "padding-left": "0px",
      width: "32px",
      height: "32px",
    });
  }
});

test("timeline strip at phone width: the fold button is a borderless icon button", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await loadRoute(page, `#/case/${runId}/explore/timeline`);
  const fold = page.locator("button.tl-strip-fold");
  expect(pick(await styleOf(fold, PROPS), ["background-color", "border-top-color", "padding-left"])).toEqual({
    "background-color": "rgba(0, 0, 0, 0)",
    "border-top-color": "rgba(0, 0, 0, 0)",
    "padding-left": "0px",
  });
});

test("evidence tree: muted count badges keep their fill; the tree region is positioned", async ({ page }) => {
  await loadRoute(page, `#/case/${runId}/explore/files`);
  const badge = page.locator(".case-tree-item .badge.muted").first();
  expect(pick(await styleOf(badge, PROPS), ["background-color", "padding-left"])).toEqual({
    "background-color": "rgb(234, 238, 243)",
    "padding-left": "0px",
  });
  // On a stage without the tree chunk, too (the wait pill anchors to it).
  await loadRoute(page, `#/case/${runId}/process`);
  await expect(page.getByTestId("tree-region")).toHaveCSS("position", "relative");
});

test("search options: checkboxes and fields do not take the top-bar search field's style", async ({
  page,
}) => {
  await loadRoute(page, `#/case/${runId}/explore/files`);
  await page.locator(".search-options-trigger").click();
  const popover = page.locator(".search-options-popover");
  const box = await styleOf(popover.locator('input[type="checkbox"]').first(), PROPS);
  expect(pick(box, ["width", "height"])).toEqual({ width: "16px", height: "16px" });
  const field = await styleOf(popover.locator("#so-path"), PROPS);
  expect(field["padding-left"]).toBe("8px");
});

test("evidence tree: opening the case list does not restyle it", async ({ page }) => {
  await loadRoute(page, `#/case/${runId}/explore/files`);
  const tree = page.locator('[role="tree"]').first();
  const names = ["border-left-width", "padding-left", "row-gap"];
  const before = await styleOf(tree, names);
  expect(before["border-left-width"]).toBe("0px");
  await page.locator(".case-picker-trigger").click();
  await page.getByRole("button", { name: "전환/삭제…" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  expect(await styleOf(tree, names)).toEqual(before);
});

test("a lazy stylesheet that failed once is fetched again by 다시 시도", async ({ page }) => {
  let requests = 0;
  await page.route(/\/assets\/Viewer-[^/]+\.css$/, (route) => {
    requests += 1;
    return requests === 1 ? route.abort() : route.continue();
  });
  await loadRoute(page, `#/case/${runId}/explore/files`);
  await page.locator('[role="grid"] [data-row-key="files:/candidates/1"]').click();
  const alert = page.getByRole("alert").filter({ hasText: "화면을 불러오지 못했습니다" });
  await expect(alert).toBeVisible();
  await alert.getByRole("button", { name: "다시 시도" }).click();
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  await expect(viewer.locator(".viewer-title")).toBeVisible();
  await expect(viewer).toHaveCSS("display", "flex");
  expect(requests).toBe(2);
});
