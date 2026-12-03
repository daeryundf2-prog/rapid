// Run with node --test. This CLI owns its isolated server, so it needs no Playwright webServer.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const exec = promisify(execFile);
const cli = fileURLToPath(new URL("./console-drive.mjs", import.meta.url));
const script = fileURLToPath(new URL("./scenarios/files.json", import.meta.url));

test("headless CLI selects synthetic files, applies a filter and opens the command palette", async (t) => {
  const scratch = mkdtempSync(join(tmpdir(), "verify-console-"));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  const output = join(scratch, "artifacts");
  const scenario = JSON.parse(readFileSync(script, "utf8"));
  const map = JSON.parse(readFileSync(new URL("../feature-map.json", import.meta.url), "utf8"));
  // Each route resolves its own mapped selector on the real, built page before the next opens.
  const routes = Object.entries(map.features).filter(
    ([, f]) => f.kind === "screen" && f.route.includes("{runId}"),
  );
  assert.ok(routes.length >= 13);
  const steps = [
    { action: "open", feature: "screen.landing" },
    { action: "click", feature: "landing-create" },
    { action: "click", feature: "CaseWizard.button.취소", within: "CaseWizard.dialog.케이스 만들기" },
    ...routes.map(([feature]) => ({ action: "open", feature })),
    ...scenario.steps,
    { action: "shortcut", feature: "palette-button" },
    { action: "click", feature: "grid.rows", within: "screen.files", occurrence: 2 },
    { action: "click", feature: "viewer-popout" },
    {
      action: "checkpoint",
      name: "viewer-window",
      feature: "popout-status",
      contains: "메인 창의 선택을 따라갑니다",
    },
  ];
  const runScript = join(scratch, "screens.json");
  writeFileSync(runScript, JSON.stringify({ steps }));
  await exec(process.execPath, [cli, "--script", runScript, "--output", output], {
    env: { ...process.env, RAPIDTRIAGE_NO_BROWSER: "1" },
    timeout: 300_000,
  });
  const read = (name) => readFileSync(join(output, name), "utf8");
  const result = JSON.parse(read("result.json"));
  assert.equal(result.ok, true);
  assert.deepEqual(
    result.checkpoints.map(({ name }) => name),
    ["selected-files", "filtered-files", "command-palette", "viewer-window"],
  );
  const [selected, filtered, palette, viewer] = result.checkpoints;
  for (const { screenshot } of result.checkpoints) {
    assert.equal(readFileSync(join(output, screenshot)).subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
  }
  assert.equal(read(selected.snapshot).match(/checkbox .*\[checked\]/g)?.length >= 2, true);
  assert.match(read(filtered.snapshot), /row .*invoice-wire-transfer/);
  assert.equal(read(filtered.snapshot).match(/button "행 메뉴"/g)?.length, 1);
  assert.match(read(palette.snapshot), /dialog "명령 팔레트"/);
  assert.match(read(viewer.snapshot), /메인 창의 선택을 따라갑니다/);
  assert.match(read(viewer.snapshot), /heading "invoice-wire-transfer\.txt"/);
  const network = JSON.parse(read("network.json"));
  assert.ok(network.some(({ path, status }) => /\/api\/runs\/[^/]+\/files$/.test(path) && status === 200));
  assert.ok(network.every((entry) => !Object.hasOwn(entry, "headers") && !entry.path.includes("?")));
  assert.equal(result.networkRequests, network.length);
  assert.equal(result.consoleErrors, JSON.parse(read("console-errors.json")).length);
});
