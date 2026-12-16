// Socket-free comparison integration. Stand in for uvicorn after the real driver selects its cwd and HOME.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const venvPython = join(root, ".venv/bin/python");
const python = existsSync(venvPython) ? venvPython : "python"; // CI provisions Python on PATH.

test("both revisions seed a fresh sample at the same absolute path", {
  skip: process.platform === "win32",
}, (t) => {
  const temp = mkdtempSync(join(tmpdir(), "compare-server-"));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const probe = join(temp, "server");
  const log = join(temp, "samples");
  writeFileSync(
    probe,
    '#!/bin/sh\ntest ! -e "$HOME/marker" || exit 2\ntouch "$HOME/marker"\necho "$HOME" >> "$PROBE_LOG"\n',
    { mode: 0o700 },
  );
  const result = spawnSync(
    python,
    [
      "scripts/console-compare.py",
      "--base",
      "HEAD",
      "--head",
      "HEAD",
      "--script",
      "frontend/e2e/scenarios/files.json",
      "--output",
      join(temp, "synthetic-report-marker"),
    ],
    {
      cwd: root,
      env: { ...process.env, PWDEBUG: "0", RAPIDTRIAGE_PYTHON: probe, PROBE_LOG: log },
      encoding: "utf8",
    },
  );
  assert.equal(result.status, 1, result.stderr); // the probe exits before readiness
  const paths = readFileSync(log, "utf8").trim().split("\n");
  assert.equal(paths.length, 2);
  assert.equal(paths[0], paths[1]);
  assert.ok(!paths[0].includes("synthetic-report-marker"), "visible evidence path contains the report name");
  assert.equal(existsSync(paths[0]), false);
});

test("both revision servers use the caller's relative interpreter path", {
  skip: process.platform === "win32",
}, (t) => {
  const temp = mkdtempSync(join(tmpdir(), "compare-interpreter-"));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const log = join(temp, "calls");
  writeFileSync(join(temp, "server"), '#!/bin/sh\necho called >> "$PROBE_LOG"\n', { mode: 0o700 });
  const result = spawnSync(
    python,
    [
      join(root, "scripts/console-compare.py"),
      "--base",
      "HEAD",
      "--head",
      "HEAD",
      "--script",
      join(root, "frontend/e2e/scenarios/files.json"),
      "--output",
      join(temp, "report"),
    ],
    {
      cwd: temp,
      env: { ...process.env, PWDEBUG: "0", RAPIDTRIAGE_PYTHON: "./server", PROBE_LOG: log },
      encoding: "utf8",
    },
  );
  assert.equal(result.status, 1, result.stderr);
  assert.equal(existsSync(log), true, result.stderr);
  assert.deepEqual(readFileSync(log, "utf8").trim().split("\n"), ["called", "called"]);
});
