import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("./console-drive.mjs", import.meta.url));
const script = fileURLToPath(new URL("./scenarios/files.json", import.meta.url));
const debugKeys = ["PWDEBUG", "npm_config_pwdebug", "npm_package_config_pwdebug"];

for (const key of debugKeys) {
  test(`headless driver rejects inspector mode from ${key} before starting the server`, (t) => {
    const root = mkdtempSync(join(tmpdir(), "headless-check-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const output = join(root, "out");
    const env = { ...process.env, RAPIDTRIAGE_PYTHON: join(root, "missing-python") };
    for (const alias of debugKeys) delete env[alias];
    env[key] = "1";
    const run = spawnSync(process.execPath, [cli, "--script", script, "--output", output], { env });
    assert.equal(run.status, 1);
    const result = JSON.parse(readFileSync(join(output, "result.json"), "utf8"));
    assert.match(result.error, /PWDEBUG.*headless/i);
    assert.equal(result.networkRequests, 0);
  });
}
