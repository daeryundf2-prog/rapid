import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("./console-drive.mjs", import.meta.url));
const script = fileURLToPath(new URL("./scenarios/files.json", import.meta.url));

function signal(pid, value) {
  try {
    return process.kill(pid, value);
  } catch (error) {
    if (error.code !== "ESRCH") throw error;
    return false;
  }
}

for (const inheritsStderr of [true, false]) {
  test(`reclaims TERM-resistant child (inherited server stderr: ${inheritsStderr})`, {
    skip: process.platform === "win32" && "POSIX process groups",
  }, async (t) => {
    const root = mkdtempSync(join(tmpdir(), "console-shutdown-"));
    const server = join(root, "server");
    const output = join(root, "out");
    // Keep the fixture finite even if the driver is interrupted during this test.
    writeFileSync(
      server,
      `#!/bin/sh
echo "$$" > "$FIXTURE/leader"
(trap '' TERM; touch "$FIXTURE/ready"; exec sleep 20) ${inheritsStderr ? "" : "2>/dev/null"} &
echo "$!" > "$FIXTURE/child"
wait
`,
      { mode: 0o700 },
    );
    const proc = spawn(process.execPath, [cli, "--script", script, "--output", output], {
      env: { ...process.env, FIXTURE: root, RAPIDTRIAGE_PYTHON: server, PWDEBUG: "0" },
      stdio: "ignore",
    });
    const exit = once(proc, "close");
    const pid = (name) => {
      const value = Number(readFileSync(join(root, name), "utf8").trim());
      assert.ok(Number.isSafeInteger(value) && value > 1, "expected a fixture process ID");
      return value;
    };
    t.after(async () => {
      if (existsSync(join(root, "leader"))) signal(-pid("leader"), "SIGKILL");
      if (proc.exitCode === null && proc.signalCode === null) proc.kill("SIGTERM");
      await exit;
      rmSync(root, { recursive: true, force: true });
    });
    const started = Date.now();
    while (!existsSync(join(root, "ready")) || !existsSync(join(root, "child"))) {
      assert.ok(Date.now() - started < 10_000 && proc.exitCode === null, "fixture failed to start");
      await delay(25);
    }
    const child = pid("child");
    // Exercise both an unexpected leader exit and interruption of the driver itself.
    if (inheritsStderr) signal(pid("leader"), "SIGTERM");
    else proc.kill("SIGTERM");
    const deadline = Date.now() + 8_000;
    while ((proc.exitCode === null || signal(child, 0)) && Date.now() < deadline) await delay(50);
    assert.equal(signal(child, 0), false, "descendant survived the shutdown grace period");
    assert.equal(proc.exitCode, 1, "driver did not finish shutdown");
    assert.equal(JSON.parse(readFileSync(join(output, "result.json"), "utf8")).ok, false);
  });
}
