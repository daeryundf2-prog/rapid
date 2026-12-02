// Starts the rapidtriage API server for Playwright E2E.
// Uses an isolated job store + fixed token so tests are deterministic.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/** PATH 에 실제로 있는 파이썬. 우분투·데비안에는 `python` 이 없고 `python3` 만 있다 —
 *  기본값을 "python" 으로 두면 CI 바깥(개발자 PC, 컨테이너)에서 서버가 아예 안 뜨고
 *  Playwright 는 "Process from config.webServer was not able to start" 만 남긴다.
 *  `RAPIDTRIAGE_PYTHON` 이 있으면 그것이 먼저다. */
function firstPythonOnPath() {
  for (const candidate of ["python3", "python"]) {
    const probe = spawnSync(candidate, ["-c", "import sys; sys.exit(0)"], { stdio: "ignore" });
    if (probe.status === 0) return candidate;
  }
  throw new Error(
    "파이썬을 찾지 못했습니다. python3 를 설치하거나 RAPIDTRIAGE_PYTHON 에 경로를 주십시오.",
  );
}

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..", "..");
const python = process.env.RAPIDTRIAGE_PYTHON || firstPythonOnPath();
const port = process.env.RAPIDTRIAGE_E2E_PORT || "8791";
const stateDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-"));

const child = spawn(
  python,
  [
    "-c",
    "import sys; from rapidtriage.cli import web_main; sys.exit(web_main())",
    "--host",
    "127.0.0.1",
    "--port",
    port,
  ],
  {
    cwd: repoRoot,
    stdio: "inherit",
    env: {
      ...process.env,
      RAPIDTRIAGE_AUTH_TOKEN: "e2e-token",
      RAPIDTRIAGE_STATE_PATH: join(stateDir, "runs.json"),
    },
  },
);

child.on("exit", (code) => process.exit(code ?? 1));
process.on("SIGTERM", () => child.kill("SIGTERM"));
process.on("SIGINT", () => child.kill("SIGINT"));
