import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect } from "@playwright/test";
import { decodeRowRef } from "../src/contracts/rowRef.ts";

const fields = {
  open: [],
  click: [],
  fill: ["value"],
  filter: ["value"],
  selectRows: ["rows"],
  shortcut: [],
  checkpoint: ["name", "contains", "rowCount"],
};

function expand(template, params, encode = false) {
  return template.replace(/\{([^}]+)\}/g, (_, key) => {
    if (!Object.hasOwn(params, key)) throw new Error(`Missing feature parameter: ${key}`);
    return encode ? encodeURIComponent(params[key]) : params[key];
  });
}

export function compileScenario(scenario, features, runId) {
  const checkpoints = new Set();
  if (!Array.isArray(scenario?.steps) || !scenario.steps.length) throw new Error("Expected a steps array");
  const session = scenario.session ?? "authenticated";
  if (!["authenticated", "guest"].includes(session))
    throw new Error("Expected an authenticated or guest session");
  const steps = scenario.steps.map((step, index) => {
    const { action, feature, name } = step;
    const fail = (reason) => {
      throw new Error(`Step ${index + 1}: ${reason}`);
    };
    if (!Object.hasOwn(fields, action)) fail(`unknown action ${action}`);
    const allowed = ["action", "feature", "params", "within", "occurrence", ...fields[action]];
    for (const key of Object.keys(step)) if (!allowed.includes(key)) fail(`unknown field ${key}`);
    if (!Object.hasOwn(features, feature)) fail(`unknown feature ${feature}`);
    if (
      step.params !== undefined &&
      (!step.params ||
        Array.isArray(step.params) ||
        typeof step.params !== "object" ||
        !Object.values(step.params).every((value) => typeof value === "string"))
    )
      fail("params must be a string dictionary");
    const entry = features[feature];
    const params = { ...step.params, runId };
    const resolveSelector = (selector) =>
      Object.fromEntries(Object.entries(selector).map(([key, value]) => [key, expand(value, params)]));
    const selector = resolveSelector(entry.selector);
    if (step.within !== undefined && !Object.hasOwn(features, step.within)) fail("unknown scope feature");
    const scope = step.within === undefined ? undefined : resolveSelector(features[step.within].selector);
    if (step.occurrence !== undefined && !(Number.isSafeInteger(step.occurrence) && step.occurrence >= 1)) {
      fail("occurrence must be a one-based index");
    }
    if (action === "checkpoint") {
      if (
        typeof name !== "string" ||
        !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(name) ||
        name === "failure" ||
        checkpoints.has(name)
      ) {
        fail("checkpoint names must be unique filename-safe identifiers");
      }
      if (step.contains !== undefined && typeof step.contains !== "string") fail("contains must be text");
      if (
        step.rowCount !== undefined &&
        (feature !== "grid.rows" ||
          step.occurrence !== undefined ||
          !Number.isSafeInteger(step.rowCount) ||
          step.rowCount < 1)
      )
        fail("rowCount requires grid.rows and a positive count");
      checkpoints.add(name);
    }
    if ((action === "filter" || action === "fill") && typeof step.value !== "string")
      fail(`${action} requires a string value`);
    if (
      action === "selectRows" &&
      (!Array.isArray(step.rows) ||
        !step.rows.length ||
        !step.rows.every((row) => Number.isSafeInteger(row) && row >= 1))
    )
      fail("rows must be one-based indices");
    if (action === "shortcut" && !entry.shortcut) fail(`no shortcut declared for ${feature}`);
    if (action === "open" && entry.kind !== "screen") fail("open requires a screen feature");
    if (action === "open" && feature === "screen.token" && session !== "guest") {
      fail('screen.token requires "session": "guest" in the scenario');
    }
    const route = action === "open" ? expand(entry.route, params, true) : undefined;
    if (action === "open" && !/^\/v2\/(?:[?#]|$)/.test(route))
      fail(`feature has no navigable console route: ${route}`);
    return { ...step, selector, scope, route, keys: entry.shortcut };
  });
  if (!checkpoints.size) throw new Error("At least one checkpoint is required");
  return steps;
}

export function locate(page, selector) {
  if (selector.testId) return page.getByTestId(selector.testId);
  if (selector.role) {
    const matches = page.getByRole(selector.role, { name: selector.name, exact: true });
    return selector.id ? matches.and(page.locator(`[id=${JSON.stringify(selector.id)}]`)) : matches;
  }
  throw new Error("Expected a testId or role selector");
}

export async function checkpoint(page, output, result, name, redact) {
  const prefix = `${String(result.checkpoints.length + 1).padStart(2, "0")}-${name}`;
  const screenshot = `${prefix}.png`;
  const snapshot = `${prefix}.aria.yml`;
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  await page.screenshot({ path: join(output, screenshot), animations: "disabled", caret: "hide" });
  writeFileSync(join(output, snapshot), redact(await page.locator("body").ariaSnapshot()));
  result.checkpoints.push({ name, screenshot, snapshot });
}

async function openViewerWindow(page, activate) {
  const opener = await page.opener();
  const host = opener ?? page;
  const encoded = /[?&]row=([^&]+)/.exec(new URL(host.url()).hash)?.[1];
  const row = decodeRowRef(encoded);
  if (!row) throw new Error("Select a grid row before opening the viewer window");
  // Only an open-screen step is idempotent. An explicit input belongs to the
  // active page, even when that page is itself the viewer.
  let popup = opener && !activate ? page : undefined;
  if (!opener) {
    for (const other of page.context().pages()) {
      if (new URL(other.url()).searchParams.get("popout") === "viewer" && (await other.opener()) === page) {
        popup = other;
        break;
      }
    }
  }
  if (!popup) {
    const trigger = activate ?? (() => page.getByTestId("viewer-popout").click());
    [popup] = await Promise.all([page.waitForEvent("popup"), trigger()]);
  } else if (activate) {
    await activate();
  }
  // Only state from the main window populates this locator in the popout.
  await popup.waitForFunction(
    (locator) => document.querySelector(".popout-main")?.getAttribute("data-row") === locator,
    row.locator,
  );
  return popup;
}

export async function performStep(page, step, options) {
  const viewerScreen = step.feature === "screen.viewer-window";
  if (step.action === "open") {
    if (viewerScreen) page = await openViewerWindow(page);
    else page = (await page.opener()) ?? page;
  }
  const scope = step.scope ? locate(page, step.scope) : page;
  const matches = locate(scope, step.selector);
  const target = step.occurrence === undefined ? matches : matches.nth(step.occurrence - 1);
  const activatesViewer = step.feature === "viewer-popout" || step.feature === "command.viewer.popout";
  switch (step.action) {
    case "open":
      if (!viewerScreen) await page.goto(new URL(step.route, options.base).href);
      await target.waitFor({ state: "visible" });
      break;
    case "click": {
      if (activatesViewer) return openViewerWindow(page, () => target.click());
      const opener = step.feature === "popout-return" ? await page.opener() : null;
      await target.click();
      return opener ?? page;
    }
    case "fill":
    case "filter":
      if (await target.evaluate((el) => el.tagName === "SELECT")) await target.selectOption(step.value);
      else await target.fill(step.value);
      if (step.action === "filter") await target.press("Enter");
      break;
    case "selectRows": {
      const grid = page.getByTestId("grid-region").getByRole("grid");
      // Virtual rows are fixed-height. Scroll the same grid a user would, then wait for the
      // requested absolute index and its real checkbox (skeletons never have one).
      const loaded = grid.locator("[data-row-key][data-index]");
      await loaded.first().waitFor({ state: "visible" });
      for (const number of step.rows) {
        const row = target.and(grid.locator(`[data-row-key][data-index="${number - 1}"]`));
        if (!(await row.count())) {
          const height = await loaded.first().evaluate((el) => el.getBoundingClientRect().height);
          await grid.evaluate((el, top) => el.scrollTo({ top }), (number - 1) * height);
        }
        await row.getByRole("checkbox").check();
        await row.focus();
      }
      break;
    }
    case "shortcut": {
      const press = () => page.keyboard.press(step.keys.replace(/^Ctrl\+/, "Control+"));
      if (activatesViewer) return openViewerWindow(page, press);
      await press();
      break;
    }
    case "checkpoint": {
      if (step.rowCount !== undefined) {
        const rows = target.and(page.locator("[data-row-key][data-index]"));
        const normalize = (value) => value.replace(/\s+/g, " ").trim().toLowerCase();
        const needle = normalize(step.contains ?? "");
        await expect
          .poll(
            async () => {
              // Observe count and text in one DOM read while the filter response replaces the grid.
              const texts = await rows.allInnerTexts();
              return { count: texts.length, matched: texts.some((text) => normalize(text).includes(needle)) };
            },
            { timeout: 12_000, message: "unexpected visible rows at the filtered checkpoint" },
          )
          .toEqual({ count: step.rowCount, matched: true });
      } else {
        const expected =
          step.contains === undefined ? target : target.filter({ hasText: step.contains }).first();
        await expected.waitFor({ state: "visible" });
      }
      await checkpoint(page, options.output, options.result, step.name, options.redact);
      break;
    }
  }
  return page;
}
