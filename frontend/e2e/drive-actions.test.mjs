import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { compileScenario, performStep } from "./drive-actions.mjs";

const features = {
  files: {
    kind: "screen",
    selector: { role: "grid", name: "파일 목록" },
    route: "/v2/#/case/{runId}/explore/files",
  },
  query: { selector: { role: "searchbox", name: "이 목록에서 찾기" } },
  "screen.token": { kind: "screen", selector: { testId: "token-gate" }, route: "/v2/" },
  popout: { kind: "screen", selector: { testId: "popout-shell" }, route: "/v2/?popout=viewer" },
  landing: { kind: "screen", selector: { testId: "landing" }, route: "/v2/" },
  palette: { selector: { testId: "palette-button" }, shortcut: "Control+k" },
  item: {
    kind: "screen",
    selector: { testId: "item-{id}" },
    route: "/v2/#/case/{runId}/explore/artifacts/{id}",
  },
};
const capture = { action: "checkpoint", feature: "files", name: "grid" };
const compile = (...steps) => compileScenario({ steps: [...steps, capture] }, features, "synthetic-case");

test("screen routes, parameterised selectors and shortcuts resolve from the map", () => {
  const [open, shortcut] = compile(
    { action: "open", feature: "item", params: { id: "a/b" } },
    { action: "shortcut", feature: "palette" },
  );
  assert.equal(compile({ action: "open", feature: "landing" })[0].route, "/v2/");
  assert.equal(compile({ action: "open", feature: "popout" })[0].route, "/v2/?popout=viewer");
  assert.equal(open.route, "/v2/#/case/synthetic-case/explore/artifacts/a%2Fb");
  assert.deepEqual(open.selector, { testId: "item-a/b" });
  assert.equal(shortcut.keys, "Control+k");
});

test("invalid scenarios cannot launch a server or write an arbitrary filename", () => {
  for (const step of [
    { ...capture, name: "../other" },
    { ...capture, name: "failure" },
    capture,
    { action: "open", feature: "screen.token" },
    { action: "click", feature: "unknown" },
    { action: "shortcut", feature: "query" },
    { action: "open", feature: "item" },
    { action: "selectRows", feature: "files", rows: [0] },
    { action: "click", feature: "files", selector: "#arbitrary" },
  ])
    assert.throws(() => compile(step));
});

test("filter fills the exact mapped field and commits once, shortcut uses page keyboard", async () => {
  const events = [];
  const target = {
    fill: (value) => events.push(["fill", value]),
    press: (key) => events.push(["press", key]),
  };
  const page = {
    getByRole: (role, options) => {
      events.push([role, options]);
      return target;
    },
    getByTestId: () => target,
    keyboard: { press: (key) => events.push(["keyboard", key]) },
  };
  const [filter, shortcut] = compile(
    { action: "filter", feature: "query", value: "invoice" },
    { action: "shortcut", feature: "palette" },
  );
  await performStep(page, filter, {});
  await performStep(page, shortcut, {});
  assert.deepEqual(events, [
    ["searchbox", { name: "이 목록에서 찾기", exact: true }],
    ["fill", "invoice"],
    ["press", "Enter"],
    ["keyboard", "Control+k"],
  ]);
});

test("a rejected script leaves machine-readable failure artifacts and a rerun preserves them", (t) => {
  const root = mkdtempSync(join(tmpdir(), "drive-validation-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const output = join(root, "artifacts");
  const script = join(root, "scenario.json");
  writeFileSync(script, "invalid JSON");
  const cli = fileURLToPath(new URL("./console-drive.mjs", import.meta.url));
  const run = () =>
    spawnSync(process.execPath, [cli, "--script", script, "--output", output], { encoding: "utf8" });
  assert.equal(run().status, 1);
  const read = (name) => JSON.parse(readFileSync(join(output, name), "utf8"));
  const failure = read("result.json");
  assert.equal(failure.ok, false);
  assert.ok(failure.error);
  assert.deepEqual(failure.checkpoints, []);
  assert.deepEqual(read("network.json"), []);
  assert.deepEqual(read("console-errors.json"), []);
  assert.match(run().stderr, /Output directory must be empty/);
  assert.deepEqual(read("result.json"), failure);
});

test("the shipped file checkpoint rejects an ignored filter with a matching and an unrelated row", async (t) => {
  const scenario = JSON.parse(readFileSync(new URL("./scenarios/files.json", import.meta.url)));
  const map = JSON.parse(readFileSync(new URL("../feature-map.json", import.meta.url)));
  const step = compileScenario(scenario, map.features, "synthetic").find((s) => s.name === "filtered-files");
  function locator(rows) {
    return {
      getByRole: () => locator(rows),
      and: () => locator(rows),
      allInnerTexts: () => rows.slice(),
      filter: ({ hasText }) => locator(rows.filter((row) => row.includes(hasText))),
      first: () => locator(rows.slice(0, 1)),
      nth: (index) => locator(rows.slice(index, index + 1)),
      waitFor: ({ state }) => assert.equal(rows.length > 0, state === "visible", "unexpected visible rows"),
    };
  }
  const matches = ["invoice-wire-transfer.txt", "unrelated.txt"];
  const page = {
    getByRole: () => locator(matches),
    locator: (selector) =>
      selector === "body" ? { ariaSnapshot: () => matches.join("\n") } : locator(matches),
    evaluate: () => {},
    screenshot: () => {},
  };
  const output = mkdtempSync(join(tmpdir(), "filter-checkpoint-"));
  t.after(() => rmSync(output, { recursive: true, force: true }));
  const options = { output, result: { checkpoints: [] }, redact: (text) => text };
  await assert.rejects(performStep(page, step, options), /unexpected visible rows/);
  assert.equal(options.result.checkpoints.length, 0);
  matches.pop();
  await performStep(page, step, options);
  assert.equal(options.result.checkpoints.length, 1);
});

test("opening the viewer waits for its popup to receive the main window's selected row", async () => {
  const map = JSON.parse(readFileSync(new URL("../feature-map.json", import.meta.url)));
  const [open, click, shortcut] = compileScenario(
    {
      steps: [
        { action: "open", feature: "screen.viewer-window" },
        { action: "click", feature: "viewer-popout" },
        { action: "shortcut", feature: "command.viewer.popout" },
        { action: "checkpoint", feature: "popout-status", name: "viewer" },
      ],
    },
    map.features,
    "synthetic",
  );
  const events = [];
  let receivedRow = null;
  const popup = {
    waitForFunction: (predicate, expectedRow) => {
      const document = { querySelector: () => ({ getAttribute: () => receivedRow }) };
      assert.ok(
        runInNewContext(`(${predicate})(expectedRow)`, { document, expectedRow }),
        "row not received",
      );
    },
    getByTestId: () => ({ waitFor: () => {} }),
  };
  const main = {
    url: () => "http://localhost/v2/#/case/synthetic/explore/files?row=files%7C%7C%2Fcandidates%2F3%7C",
    opener: () => null,
    context: () => ({ pages: () => [main] }),
    getByTestId: (id) => ({ click: () => events.push(id), waitFor: () => {} }),
    keyboard: { press: (keys) => events.push(keys) },
    goto: () => events.push("orphan navigation"),
    waitForEvent: (name) => {
      events.push(name);
      return popup;
    },
  };
  await assert.rejects(performStep(main, open, { base: "http://localhost" }), /row not received/);
  receivedRow = "/candidates/2";
  await assert.rejects(performStep(main, open, { base: "http://localhost" }), /row not received/);
  receivedRow = "/candidates/3";
  assert.equal(await performStep(main, open, { base: "http://localhost" }), popup);
  assert.equal(await performStep(main, click, {}), popup);
  assert.equal(await performStep(main, shortcut, {}), popup);
  assert.deepEqual(events, [...Array(4).fill(["popup", "viewer-popout"]).flat(), "popup", "Control+Shift+V"]);
});

test("a transient empty grid cannot satisfy the count while later unfiltered rows satisfy the text", async (t) => {
  const scenario = JSON.parse(readFileSync(new URL("./scenarios/files.json", import.meta.url)));
  const map = JSON.parse(readFileSync(new URL("../feature-map.json", import.meta.url)));
  const step = compileScenario(scenario, map.features, "synthetic").find((s) => s.name === "filtered-files");
  const invoice = "invoice-wire-transfer.txt";
  const unfiltered = [invoice, "unrelated.txt"];
  const frames = [unfiltered, [], unfiltered, [invoice]];
  let rendered = [];
  function observe() {
    rendered = frames.shift() ?? rendered;
    return rendered;
  }
  function locator(select = (rows) => rows) {
    return {
      getByRole: () => locator(select),
      and: () => locator(select),
      nth: (i) => locator((rows) => select(rows).slice(i, i + 1)),
      first: () => locator((rows) => select(rows).slice(0, 1)),
      filter: ({ hasText }) => locator((rows) => select(rows).filter((row) => row.includes(hasText))),
      waitFor: ({ state }) => assert.equal(select(observe()).length > 0, state === "visible"),
      allInnerTexts: () => select(observe()),
    };
  }
  const output = mkdtempSync(join(tmpdir(), "transient-grid-"));
  t.after(() => rmSync(output, { recursive: true, force: true }));
  const page = {
    getByRole: () => locator(),
    locator: (selector) => (selector === "body" ? { ariaSnapshot: () => rendered.join("\n") } : locator()),
    evaluate: () => {},
    screenshot: () => {},
  };
  const result = { checkpoints: [] };
  await performStep(page, step, { output, result, redact: (text) => text });
  assert.equal(readFileSync(join(output, result.checkpoints[0].snapshot), "utf8"), invoice);
});

test("viewer actions dispatch on the active window and reuse the main window's live viewer", async () => {
  const events = [];
  const main = {
    opener: () => null,
    url: () => "http://localhost/v2/#/case/synthetic/explore/files?row=files%7C%7C%2Fcandidates%2F3%7C",
    context: () => ({ pages: () => [main, popup] }),
    getByTestId: () => ({ click: () => events.push("main click") }),
    keyboard: { press: () => events.push("main shortcut") },
    waitForEvent: () => {
      throw new Error("already-open viewer emits no new popup");
    },
  };
  const popup = {
    opener: () => main,
    url: () => "http://localhost/v2/?popout=viewer&host=synthetic",
    waitForFunction: (_fn, row) => assert.equal(row, "/candidates/3"),
    waitForEvent: async () => {
      await new Promise((resolve) => setImmediate(resolve));
      throw new Error("no popup opened");
    },
    getByTestId: () => ({
      waitFor: () => {},
      click: async () => {
        events.push("popup click");
        throw new Error("missing popout control");
      },
    }),
    keyboard: { press: () => events.push("popup shortcut") },
  };
  const click = { action: "click", feature: "viewer-popout", selector: { testId: "viewer-popout" } };
  const shortcut = { ...click, action: "shortcut", feature: "command.viewer.popout", keys: "Ctrl+Shift+V" };
  const open = {
    ...click,
    action: "open",
    feature: "screen.viewer-window",
    selector: { testId: "popout-shell" },
  };
  assert.equal(await performStep(popup, open, {}), popup);
  await assert.rejects(performStep(popup, click, {}), /missing popout control/);
  await assert.rejects(performStep(popup, shortcut, {}), /no popup opened/);
  assert.equal(await performStep(main, shortcut, {}), popup);
  assert.equal(await performStep(main, click, {}), popup);
  assert.equal(await performStep(main, open, {}), popup);
  assert.deepEqual(events, ["popup click", "popup shortcut", "main shortcut", "main click"]);
});
