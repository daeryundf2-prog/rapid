import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";

// WHY: Windows-format EVTX fixtures exercise the default triage run, which omits `binxml_system_fields`.
const TOKEN = "e2e-token";
let base: string | undefined;
let runId: string;

test.beforeAll(async ({ request }) => {
  base = mkdtempSync(join(tmpdir(), "rt-v2-event-meaning-"));
  const root = join(base, "evidence");
  execFileSync(
    process.env.RAPIDTRIAGE_PYTHON || "python",
    [
      "-c",
      `
import sys
from pathlib import Path
from tests.test_parser_quality_eventlog import BASE_TIME, Event, EvtxWriter, filetime, logon_event, u32, write_evtx, wstr

logs = Path(sys.argv[1]) / 'Windows' / 'System32' / 'winevt' / 'Logs'
writer = EvtxWriter()
writer.build_chunk([logon_event(1, filetime(BASE_TIME), user='alice', logon_id=0x10)])
write_evtx(logs / 'Security.evtx', writer)
writer = EvtxWriter()
writer.build_chunk([Event(
    record_id=1, provider='Microsoft-Windows-PowerShell', event_id=4104,
    channel='Microsoft-Windows-PowerShell/Operational', when=filetime(BASE_TIME, 10),
    data=[('MessageNumber', u32(1)), ('MessageTotal', u32(1)), ('ScriptBlockText', wstr('Get-Process')),
          ('ScriptBlockId', wstr('0f0e0d0c-0000-4000-8000-000000000001')), ('Path', wstr(''))],
)])
write_evtx(logs / 'Microsoft-Windows-PowerShell%4Operational.evtx', writer)
writer = EvtxWriter()
writer.build_chunk([Event(
    record_id=1, provider='Microsoft-Windows-Sysmon', event_id=1,
    channel='Microsoft-Windows-Sysmon/Operational', when=filetime(BASE_TIME, 20),
    data=[('UtcTime', wstr('2025-05-27 01:51:29.000')), ('ProcessGuid', wstr('{11111111-2222-3333-4444-555555555555}')),
          ('Image', wstr('C:\\\\Windows\\\\System32\\\\cmd.exe'))],
)])
write_evtx(logs / 'Microsoft-Windows-Sysmon%4Operational.evtx', writer)
`,
      root,
    ],
    { cwd: join(import.meta.dirname, "../..") },
  );
  const response = await request.post("/api/runs", {
    headers: { "X-RapidTriage-Token": TOKEN },
    data: { root, mode: "fraud", output_dir: join(base, "run"), read_only: true, wait: true },
  });
  expect(response.status(), await response.text()).toBe(202);
  runId = (await response.json()).run_id;
});

test.afterAll(() => {
  if (base) removeScratch(base);
});

/**
 * WHY: The server can still write run output (case DB, search history) under the scratch directory
 * after the last response; a leftover temporary directory must not change the evidence checks' verdict.
 */
function removeScratch(dir: string) {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  } catch (error) {
    console.warn(`left scratch directory ${dir}: ${error}`);
  }
}

async function openRecord(page: Page, type: string, path: string) {
  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  await page.evaluate(
    (hash) => {
      window.location.hash = hash;
    },
    `#/case/${runId}/explore/artifacts?types=${type}&path=${encodeURIComponent(path)}`,
  );
  const rows = page.locator('[role="grid"] [role="row"][aria-rowindex]:not([aria-rowindex="1"])');
  await expect(rows).toHaveCount(1);
  await rows.first().click();
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  await expect(viewer).toBeVisible();
  return viewer;
}

const SYSTEM_TIME = "이벤트가 로그에 기록된 시스템 시각입니다";

for (const [label, type, path, meaning] of [
  ["Security 4624", "eventlog-event", "Security.evtx", "이 컴퓨터에 로그온 세션이 만들어졌습니다."],
  [
    "Security 4624 detection",
    "eventlog-detection",
    "Security.evtx",
    "이 컴퓨터에 로그온 세션이 만들어졌습니다.",
  ],
  [
    "PowerShell 4104",
    "eventlog-event",
    "PowerShell%4Operational",
    "PowerShell이 처리한 스크립트 블록 내용입니다.",
  ],
  ["Sysmon 1", "eventlog-event", "Sysmon%4Operational", "Sysmon이 프로세스 생성을 관찰했습니다."],
] as const) {
  test(`default-run native EVTX ${label}: explanation and System/TimeCreated time note`, async ({ page }) => {
    const viewer = await openRecord(page, type, path);
    const explanation = viewer.getByRole("region", { name: "이벤트 해설" });
    await expect(explanation).toContainText(meaning);
    await expect(explanation).toContainText(SYSTEM_TIME);
    await expect(explanation).not.toContainText("해설이 없습니다");
  });
}

test("default-run EVTX file-summary row: no event explanation", async ({ page }) => {
  const viewer = await openRecord(page, "eventlog-file", "Security.evtx");
  await expect(viewer.getByRole("heading", { name: /레코드/ })).toBeVisible();
  await expect(viewer.getByRole("region", { name: "이벤트 해설" })).toHaveCount(0);
});
