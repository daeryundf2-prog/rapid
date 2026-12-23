import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { chromium } from "@playwright/test";
import { checkpoint, compileScenario, performStep } from "./drive-actions.mjs";

const harness = fileURLToPath(new URL("../../", import.meta.url));
const usage =
  "console-drive --script FILE.json --output EMPTY_DIR [--repo-root CHECKOUT] [--state RUNS_JSON]";
const { values } = parseArgs({
  options: {
    script: { type: "string" },
    output: { type: "string" },
    "repo-root": { type: "string" },
    "scratch-dir": { type: "string" },
    state: { type: "string" },
    "fixed-sample-times": { type: "boolean", default: false },
    help: { type: "boolean", short: "h" },
  },
});
const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));

function startServer(python, repo, scratch, token, fixedTimes) {
  // Port zero lets the OS allocate the listener atomically. Never reuse a developer's server.
  // cwd + PYTHONPATH select the requested ref even when the harness venv is an editable install.
  const outputRoots = [scratch, ...(values.state ? [dirname(resolve(values.state))] : [])].join(delimiter);
  const ownProcessGroup = process.platform !== "win32";
  const launcher = fixedTimes
    ? [join(harness, "frontend/e2e/console-server.py"), join(scratch, "sample")]
    : ["-m", "uvicorn"];
  const child = spawn(
    python,
    [
      ...launcher,
      "rapidtriage.api.app:app",
      "--host",
      "127.0.0.1",
      "--port",
      "0",
      "--no-access-log",
      "--no-use-colors",
    ],
    {
      cwd: repo,
      detached: ownProcessGroup,
      stdio: ["ignore", "ignore", "pipe"],
      env: {
        ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("RAPIDTRIAGE_"))),
        HOME: scratch,
        USERPROFILE: scratch,
        MPLCONFIGDIR: join(scratch, "mpl"),
        PYTHONPATH: repo,
        PYTHONNOUSERSITE: "1",
        PYTHONDONTWRITEBYTECODE: "1",
        RAPIDTRIAGE_NO_BROWSER: "1",
        RAPIDTRIAGE_AUTH_TOKEN: token,
        RAPIDTRIAGE_STATE_PATH: join(scratch, "runs.json"),
        RAPIDTRIAGE_ANALYSIS_ROOTS: join(scratch, "sample", "evidence"),
        RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS: outputRoots,
        RAPIDTRIAGE_CASE_DB_ROOTS: outputRoots,
      },
    },
  );
  // The readiness URL is emitted after uvicorn has started the target ASGI application.
  const lines = createInterface({ input: child.stderr });
  const ended = new Promise((done) => child.once("close", done));
  const ready = new Promise((ok, fail) => {
    let lastLines = [];
    // Comparison readiness includes the read-only triage run and ASGI startup.
    const timer = setTimeout(
      () => fail(new Error("Timed out starting the synthetic case server")),
      fixedTimes ? 240_000 : 60_000,
    );
    child.once("error", (error) => {
      clearTimeout(timer);
      fail(error);
    });
    child.once("close", (code, signal) => {
      clearTimeout(timer);
      fail(new Error(`Synthetic case server exited (${code ?? signal})\n${lastLines.join("\n")}`));
    });
    lines.on("line", (line) => {
      lastLines = [...lastLines.slice(-9), line];
      const match = /Uvicorn running on (http:\/\/127\.0\.0\.1:\d+)/.exec(line);
      if (match) {
        clearTimeout(timer);
        ok(match[1]);
      }
    });
  });
  function signalServer(signal) {
    if (!child.pid) return false;
    if (!ownProcessGroup) return child.kill(signal);
    // A POSIX group outlives its leader while any descendant is still in the group.
    try {
      return process.kill(-child.pid, signal);
    } catch (error) {
      if (error.code !== "ESRCH") throw error;
      return false;
    }
  }
  async function stop() {
    signalServer("SIGTERM");
    let timer;
    const escalated = new Promise((done) => {
      timer = setTimeout(() => {
        signalServer("SIGKILL");
        done();
      }, 5000);
    });
    try {
      await ended;
      // A descendant may have closed stderr before the grace period elapsed.
      if (ownProcessGroup && signalServer(0)) await escalated;
    } finally {
      clearTimeout(timer);
      lines.close();
    }
  }
  let stopping;
  const stopOnce = () => (stopping ??= stop());
  // Inherited stderr can delay "close" (and the startup failure) after the leader exits.
  if (ownProcessGroup) child.once("exit", stopOnce);
  return { ready, stop: stopOnce };
}

async function drive() {
  if (!values.script || !values.output) throw new Error(usage);
  const output = resolve(values.output);
  mkdirSync(output, { recursive: true });
  if (readdirSync(output).length) throw new Error("Output directory must be empty");
  const lock = join(output, ".running");
  mkdirSync(lock);
  const repo = resolve(values["repo-root"] ?? harness);
  const python =
    process.env.RAPIDTRIAGE_PYTHON ||
    join(harness, process.platform === "win32" ? ".venv/Scripts/python.exe" : ".venv/bin/python");
  const token = randomBytes(32).toString("hex");
  const errors = [];
  const network = [];
  const result = { ok: false, checkpoints: [], consoleErrors: 0, networkRequests: 0 };
  const write = (name, data) => writeFileSync(join(output, name), `${JSON.stringify(data, null, 2)}\n`);
  let scratch, server, browser, page, currentStep;
  const redact = (message) => {
    let text = String(message).replaceAll(token, "[credential]");
    for (const [value, label] of [
      [scratch && realpathSync(scratch), "<sample>"],
      [scratch, "<sample>"],
      [repo, "<checkout>"],
      [harness, "<harness>/"],
      [homedir(), "<home>"],
    ]) {
      if (value) text = text.replaceAll(value, label);
    }
    return text;
  };
  const abort = new AbortController();
  function interrupt() {
    abort.abort(new Error("Driver interrupted"));
    void browser?.close().catch(() => {});
    void server?.stop();
  }
  process.once("SIGINT", interrupt);
  process.once("SIGTERM", interrupt);
  try {
    // Playwright's inspector overrides even an explicit headless launch.
    const debug =
      process.env.PWDEBUG ?? process.env.npm_config_pwdebug ?? process.env.npm_package_config_pwdebug;
    if (debug && !["0", "false", "console"].includes(debug))
      throw new Error("PWDEBUG inspector mode is incompatible with the headless driver");
    const scenario = readJson(resolve(values.script));
    const { features } = readJson(join(harness, "frontend/feature-map.json"));
    compileScenario(scenario, features, "sample"); // reject invalid steps before allocating any resources
    if (!existsSync(join(repo, "rapidtriage/web/static/v2/index.html")))
      throw new Error("Built v2 console missing from --repo-root");
    if (values["scratch-dir"]) {
      // Acquire a new directory before taking ownership of cleanup. Never reuse existing state.
      const requested = resolve(values["scratch-dir"]);
      mkdirSync(requested, { mode: 0o700 });
      scratch = requested;
    } else {
      scratch = mkdtempSync(join(tmpdir(), "rapid-console-"));
    }
    if (values.state) copyFileSync(resolve(values.state), join(scratch, "runs.json"));
    const fixedTimes = values["fixed-sample-times"];
    server = startServer(python, repo, scratch, token, fixedTimes);
    const base = await server.ready;
    const sample = join(scratch, "sample");
    const endpoint = fixedTimes ? "/api/runs/import" : "/api/sample-case/run";
    const request = fixedTimes
      ? { output_dir: join(sample, "run-output") }
      : { output_dir: sample, read_only: true };
    const seeded = await fetch(new URL(endpoint, base), {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-RapidTriage-Token": token },
      body: JSON.stringify(request),
      signal: AbortSignal.any([abort.signal, AbortSignal.timeout(180_000)]),
    });
    if (seeded.status !== 201)
      throw new Error(`Synthetic case request returned ${seeded.status}: ${await seeded.text()}`);
    const payload = await seeded.json();
    const runId = (fixedTimes ? payload : payload.run)?.run_id;
    if (typeof runId !== "string" || !runId) throw new Error("Synthetic case has no run_id");
    browser = await chromium.launch({ headless: true, handleSIGINT: false, handleSIGTERM: false });
    abort.signal.throwIfAborted();
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      locale: "ko-KR",
      timezoneId: "UTC",
      colorScheme: "light",
      reducedMotion: "reduce",
      serviceWorkers: "block",
    });
    await context.route(/^https?:\/\//, (route) =>
      new URL(route.request().url()).origin === base ? route.continue() : route.abort(),
    );
    if (scenario.session !== "guest")
      await context.addInitScript(
        ({ origin, credential }) => {
          if (location.origin === origin) sessionStorage.setItem("rapidtriage.authToken", credential);
        },
        { origin: base, credential: token },
      );
    context.setDefaultTimeout(12_000);
    context.setDefaultNavigationTimeout(30_000);
    page = await context.newPage();
    context.on("console", (message) => {
      if (message.type() === "error") errors.push({ type: "console", message: redact(message.text()) });
    });
    context.on("weberror", (event) =>
      errors.push({ type: "pageerror", message: redact(event.error().message) }),
    );
    const inFlight = new Map();
    context.on("request", (request) => {
      const url = new URL(request.url());
      const record = {
        method: request.method(),
        path: url.origin === base ? redact(url.pathname) : "<external>",
        type: request.resourceType(),
        status: null,
      };
      inFlight.set(request, record);
      network.push(record);
    });
    context.on("response", (response) => {
      const entry = inFlight.get(response.request());
      if (entry) entry.status = response.status();
    });
    context.on("requestfinished", (request) => inFlight.delete(request));
    context.on("requestfailed", (request) => {
      const entry = inFlight.get(request);
      if (entry) entry.failure = redact(request.failure()?.errorText ?? "failed");
      inFlight.delete(request);
    });
    await page.goto(`${base}/v2/`);
    for (const [index, step] of compileScenario(scenario, features, runId).entries()) {
      currentStep = `Step ${index + 1} (${step.action} ${step.feature})`;
      page = await performStep(page, step, { base, output, result, redact });
    }
    result.ok = true;
  } catch (error) {
    result.error = redact([currentStep, error.message].filter(Boolean).join(": "));
    if (page && !page.isClosed() && !abort.signal.aborted) {
      try {
        await checkpoint(page, output, result, "failure", redact);
      } catch (captureError) {
        result.captureError = redact(captureError.message);
      }
    }
  } finally {
    try {
      await browser?.close();
    } finally {
      await server?.stop();
      if (scratch) rmSync(scratch, { recursive: true, force: true });
      process.off("SIGINT", interrupt);
      process.off("SIGTERM", interrupt);
      result.consoleErrors = errors.length;
      result.networkRequests = network.length;
      write("console-errors.json", errors);
      write("network.json", network);
      write("result.json", result);
      rmSync(lock, { recursive: true });
    }
  }
  if (!result.ok) throw new Error(result.error);
}

try {
  if (values.help)
    console.log(`${usage}
JSON script: {"steps": [...]} (see frontend/e2e/scenarios/files.json).
--state starts the server with a saved run list, e.g. one with a failed run.
Set "session": "guest" to capture the unauthenticated screen.token form.
Each step names an action and feature from frontend/feature-map.json:
  open       visit a screen route; screen.viewer-window opens the selected row in its popup
  click      click the mapped control
  fill       fill the field with value, leaving the selection open
  choose     pick the option with value in a list
  filter     fill the field with value and press Enter
  selectRows check rows by one-based data indices, e.g. "rows": [1, 2]
  shortcut   press the mapped shortcut
  checkpoint save a screenshot and accessibility snapshot with a unique name;
             optionally wait for contains text and a positive rowCount on grid.rows
Use params for selector/route placeholders, within for a parent feature, or occurrence
for a one-based match on repeated elements. At least one checkpoint is required.`);
  else await drive();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
