// Socket-free comparison integration. Stand in for uvicorn after the real driver selects its cwd and HOME.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const python = join(root, ".venv/bin/python");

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
      join(temp, "report"),
    ],
    { cwd: root, env: { ...process.env, RAPIDTRIAGE_PYTHON: probe, PROBE_LOG: log }, encoding: "utf8" },
  );
  assert.equal(result.status, 1, result.stderr); // the probe exits before readiness
  const paths = readFileSync(log, "utf8").trim().split("\n");
  assert.equal(paths.length, 2);
  assert.equal(paths[0], paths[1]);
  assert.equal(existsSync(paths[0]), false);
});
