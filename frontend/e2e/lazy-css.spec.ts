import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Locator, type Page, test } from "@playwright/test";

// Lazily loaded chunks add their CSS after the entry stylesheet, so a rule must not depend on
// stylesheet order. These computed styles are the ones of the single-stylesheet console (main
// before code-splitting, light theme, 1440×900); each element sits where a lazy chunk's rule
// meets an entry rule of equal specificity.
const TOKEN = "e2e-token";
const HEADERS = { "X-RapidTriage-Token": TOKEN };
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
  const outputDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-lazy-css-"));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: outputDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  const list = await request.get("/api/runs", { headers: HEADERS });
  runId = ((await list.json()) as { runs: Array<{ run_id: string }> }).runs[0]?.run_id ?? "";
  expect(runId).not.toBe("");
});

async function open(page: Page, hash: string) {
  await page.addInitScript((token) => sessionStorage.setItem("rapidtriage.authToken", token), TOKEN);
  await page.goto(`/v2/${hash}`);
}

async function styleOf(locator: Locator, props: readonly string[]): Promise<Record<string, string>> {
  await expect(locator).toBeVisible();
  return locator.evaluate((el, names) => {
    const style = getComputedStyle(el);
    return Object.fromEntries(names.map((name) => [name, style.getPropertyValue(name)]));
  }, props);
}

const pick = (style: Record<string, string>, names: readonly string[]) =>
  Object.fromEntries(names.map((name) => [name, style[name]]));

test("meta view: path buttons and hashes stay monospace at the surrounding size", async ({ page }) => {
  const row = encodeURIComponent("files||/candidates/2||");
  await open(page, `#/case/${runId}/explore/files?row=${row}&mode=meta`);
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
  await open(page, `#/case/${runId}/explore/timeline`);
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
  await open(page, `#/case/${runId}/explore/timeline`);
  const fold = page.locator("button.tl-strip-fold");
  expect(pick(await styleOf(fold, PROPS), ["background-color", "border-top-color", "padding-left"])).toEqual({
    "background-color": "rgba(0, 0, 0, 0)",
    "border-top-color": "rgba(0, 0, 0, 0)",
    "padding-left": "0px",
  });
});

test("evidence tree: muted count badges keep their fill; the tree region is positioned", async ({ page }) => {
  await open(page, `#/case/${runId}/explore/files`);
  const badge = page.locator(".case-tree-item .badge.muted").first();
  expect(pick(await styleOf(badge, PROPS), ["background-color", "padding-left"])).toEqual({
    "background-color": "rgb(234, 238, 243)",
    "padding-left": "0px",
  });
  // On a stage without the tree chunk, too (the wait pill anchors to it).
  await open(page, `#/case/${runId}/process`);
  await expect(page.getByTestId("tree-region")).toHaveCSS("position", "relative");
});
