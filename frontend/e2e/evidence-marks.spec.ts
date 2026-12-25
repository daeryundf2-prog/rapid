import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Locator, type Page, test } from "@playwright/test";
import { HEADERS, loadRoute, removeScratch } from "./helpers";

// WHY: a finding is read with these marks beside it (hash not checked, a copy's time, an unproven time
// zone, the zone of the page, where the record came from, a list that was not read). Each test fails
// when its mark is gone, hidden, cut off or covered.

const FOLDER = join(
  "Users",
  "alice",
  "Documents",
  "2026 프로젝트 자료 보관함",
  "거래처별 계약 및 송금 증빙 모음",
);
const FILE = "2026년 4월 해외 송금 확인서 최종 수정본.txt";

let base: string | undefined;
let runId = "";

test.use({ viewport: { width: 1440, height: 900 }, timezoneId: "Asia/Seoul", locale: "ko-KR" });

test.beforeAll(async ({ request }) => {
  test.setTimeout(240_000);
  base = mkdtempSync(join(tmpdir(), "rt-v2-marks-"));
  const root = join(base, "evidence");
  mkdirSync(join(root, FOLDER), { recursive: true });
  writeFileSync(join(root, FOLDER, FILE), "송금 확인", "utf8");
  // A SOFTWARE hive: its network profile times are written in the PC's own, unnamed zone.
  execFileSync(
    process.env.RAPIDTRIAGE_PYTHON || "python",
    [
      "-c",
      `
import sys
from pathlib import Path
from tests.registry_depth_fixtures import software_hive
hive = Path(sys.argv[1]) / 'Windows' / 'System32' / 'config' / 'SOFTWARE'
hive.parent.mkdir(parents=True)
hive.write_bytes(software_hive())
`,
      root,
    ],
    { cwd: join(import.meta.dirname, "../..") },
  );
  const post = async (path: string, data: object) => {
    const response = await request.post(path, { headers: HEADERS, data, timeout: 200_000 });
    expect(response.ok(), `${path}: ${await response.text()}`).toBe(true);
    return response.json();
  };
  const { case: made } = await post("/api/cases", { case_number: `MARKS-${Date.now()}` });
  const { evidence } = await post(`/api/cases/${made.case_id}/evidence`, {
    evidence_number: "E-01",
    source_type: "folder",
    path: root,
  });
  const { run } = await post(`/api/cases/${made.case_id}/runs`, {
    evidence_citation_id: evidence.citation_id,
    mode: "fraud",
    output_dir: join(base, "run"),
    read_only: true,
    wait: true,
  });
  expect(run.status).toBe("completed");
  runId = run.run_id;
});

test.afterAll(() => {
  if (base) removeScratch(base);
});

/** On screen as a whole: every line of the text is inside its clipping boxes and nothing lies over it. */
async function expectReadable(locator: Locator, text: string) {
  await expect(locator).toContainText(text);
  await expect(locator).toBeVisible();
  await expect
    .poll(() =>
      locator.evaluate((element, wanted) => {
        const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
        const nodes: Text[] = [];
        while (walker.nextNode()) nodes.push(walker.currentNode as Text);
        const whole = nodes.map((node) => node.data).join("");
        const start = whole.indexOf(wanted);
        if (start < 0) return `"${wanted}" is not in "${whole}"`;
        const range = document.createRange();
        let offset = 0;
        for (const node of nodes) {
          const end = offset + node.length;
          if (start >= offset && start < end) range.setStart(node, start - offset);
          if (start + wanted.length > offset && start + wanted.length <= end)
            range.setEnd(node, start + wanted.length - offset);
          offset = end;
        }
        for (const box of range.getClientRects()) {
          if (box.width < 1) continue;
          for (const x of [box.left + 1, box.right - 1]) {
            const hit = document.elementFromPoint(x, box.top + box.height / 2);
            if (!hit || !(element.contains(hit) || hit.contains(element)))
              return `covered or cut at ${Math.round(x)},${Math.round(box.top)}`;
          }
          for (
            let parent = range.commonAncestorContainer.parentElement;
            parent;
            parent = parent.parentElement
          ) {
            const clip = parent.getBoundingClientRect();
            if (getComputedStyle(parent).overflowX !== "visible" && box.right > clip.right + 1)
              return `cut by .${parent.className}`;
          }
        }
        return "readable";
      }, text),
    )
    .toBe("readable");
}

const row = (page: Page, text: string) => page.locator(".grid-body .grid-row", { hasText: text }).first();

test("해시 미검증 stands in the top bar over evidence that was never hashed", async ({ page }) => {
  await loadRoute(page, `#/case/${runId}/intake`);
  await expectReadable(page.getByTestId("integrity-seal"), "해시 미검증");
});

test("사본 follows a file time that is the copy's, not the original's", async ({ page }) => {
  await loadRoute(page, `#/case/${runId}/explore/files`);
  await expectReadable(row(page, FILE).locator(".grid-copy-mark"), "사본");
});

test("현지(미확정) follows a time whose zone the evidence does not say", async ({ page }) => {
  await loadRoute(page, `#/case/${runId}/explore/timeline`);
  await expectReadable(
    page.locator(".grid-body [role=gridcell]", { hasText: "현지(미확정)" }).first(),
    "현지(미확정)",
  );
});

test("the status bar names the time zone, also in a narrow window while an analysis runs", async ({
  page,
}) => {
  await loadRoute(page, `#/case/${runId}/explore/files`);
  const zone = page.getByTestId("status-tz-menu");
  await expectReadable(zone, "UTC+09:00");
  await page.route(`**/api/runs/${runId}/analyses*`, (route) =>
    route.fulfill({
      json: {
        analyses: [
          {
            analysis_id: "busy",
            kind: "carve",
            status: "running",
            created_at: "2026-04-24T09:30:00Z",
            started_at: "2026-04-24T09:30:00Z",
            progress: { percent: 40, message: "파일을 읽는 중" },
            row_count: 0,
          },
        ],
      },
    }),
  );
  await page.reload();
  await expect(page.locator(".statusbar .status-analysis")).toBeVisible();
  for (const width of [1440, 1279, 1100, 1000, 800, 721]) {
    await page.setViewportSize({ width, height: 900 });
    await expectReadable(zone, "UTC+09:00");
  }
});

test("the viewer head shows the whole source path", async ({ page }) => {
  await loadRoute(page, `#/case/${runId}/explore/files`);
  await row(page, FILE).locator(".grid-cell-first").click();
  const source = page.getByTestId("record-head-source");
  await expectReadable(source, "Documents");
  for (const part of [...FOLDER.split(/[\\/]/).slice(-2), FILE]) await expectReadable(source, part);
});

test("a list that could not be read says 확인 못 함, never 0건", async ({ page }) => {
  await page.route(`**/api/runs/${runId}/files?*`, (route) =>
    route.fulfill({ status: 500, json: { detail: "결과 파일을 읽지 못했습니다" } }),
  );
  await loadRoute(page, `#/case/${runId}/explore/files`);
  const count = page.getByTestId("filter-result-count");
  await expectReadable(count, "확인 못 함");
  await expect(page.getByTestId("grid-region")).not.toContainText(/(^|\D)0건/);
});
