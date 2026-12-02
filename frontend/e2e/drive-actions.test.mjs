import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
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
