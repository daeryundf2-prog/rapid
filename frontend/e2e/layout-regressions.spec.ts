// WHY: jsdom has no layout; these three cuts were measured in a browser on synthetic evidence runs.
import { expect, type Page, test } from "@playwright/test";
import { HEADERS, loadRoute, runSampleCase } from "./helpers";

type Run = { run_id: string; request: { root: string } };

let runId = "";
let sample: Run;

test.beforeAll(async ({ request }) => {
  ({ runId } = await runSampleCase(request, "rt-v2-e2e-layout-"));
  const { runs } = (await (await request.get("/api/runs", { headers: HEADERS })).json()) as { runs: Run[] };
  sample = runs.find((run) => run.run_id === runId) as Run;
});

const isRunList = (url: URL) => url.pathname === "/api/runs";

for (const [count, width, height] of [
  [6, 1366, 768],
  [3, 390, 844],
  [6, 390, 844],
  [6, 320, 844],
] as const) {
  test(`landing with ${count} recent cases at ${width}x${height} keeps 케이스 만들기 in reach`, async ({
    page,
  }) => {
    const runs = Array.from({ length: count }, (_, i) => ({ ...sample, run_id: `${i}${runId.slice(1)}` }));
    await page.route(isRunList, (route) => route.fulfill({ json: { runs } }));
    await page.setViewportSize({ width, height });
    await loadRoute(page, "");
    await expect(page.locator(".landing-cases li")).toHaveCount(count);
    await page.locator(".landing-frame").evaluate((frame) => {
      frame.scrollTop = 0;
    });
    const bar = await page.getByTestId("topbar").boundingBox();
    const title = await page.locator(".landing-title").boundingBox();
    expect(title?.y ?? -1).toBeGreaterThanOrEqual((bar?.y ?? 0) + (bar?.height ?? 0));
    await page.getByTestId("landing-create").click({ timeout: 5_000 });
    await expect(page.getByRole("dialog", { name: "케이스 만들기" })).toBeVisible();
  });
}

async function topBarOverlaps(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const shown = [...document.querySelectorAll<HTMLElement>(".topbar button, .topbar input")].filter(
      (element) => element.getClientRects().length > 0,
    );
    const overlaps: string[] = [];
    shown.forEach((left, index) => {
      for (const right of shown.slice(index + 1)) {
        if (left.closest(".global-search") && right.closest(".global-search")) continue;
        const [a, b] = [left.getBoundingClientRect(), right.getBoundingClientRect()];
        if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 0.5)
          overlaps.push(`${left.ariaLabel ?? left.textContent} × ${right.ariaLabel ?? right.textContent}`);
      }
    });
    return overlaps;
  });
}

test("top bar buttons do not overlap beside a long case name and the hash seal", async ({ page }) => {
  const root = "/ev/압수물_노트북_2026_하드디스크_이미지_전체_사본.E01";
  const long = { ...sample, request: { ...sample.request, root } };
  await page.route(isRunList, (route) => route.fulfill({ json: { runs: [long] } }));
  await page.route(
    (url) => url.pathname === `/api/runs/${runId}/processing-snapshot`,
    (route) =>
      route.fulfill({
        json: { source: "case-db", run_id: runId, case_id: "c1", evidence_citation_id: "e1", snapshot: {} },
      }),
  );
  await page.route(
    (url) => url.pathname === "/api/cases/c1",
    (route) =>
      route.fulfill({
        json: {
          case: {
            case_id: "c1",
            case_number: "2026-1",
            name: "가짜 사건",
            evidence: [
              {
                citation_id: "e1",
                evidence_number: "E-001",
                display_name: "a",
                hash_verify: true,
                hash_expected: "",
                hash_status: "not_computed",
                hash_status_label: "계산 안 함",
                hash_message: "",
                hashes: {},
                runs: [],
              },
            ],
          },
        },
      }),
  );
  for (const width of [721, 740, 768, 800]) {
    await page.setViewportSize({ width, height: 844 });
    await loadRoute(page, `#/case/${runId}/explore/files`);
    await expect(page.locator(".topbar-case > :not(.case-picker)").first()).toBeVisible();
    expect(await topBarOverlaps(page), `${width}px`).toEqual([]);
  }
});

test("every view button stays on a 320px screen, whichever view is open", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 });
  for (const route of ["files", "files?view=histogram", "files?view=thumbnails", "artifacts?view=map"]) {
    await loadRoute(page, `#/case/${runId}/explore/${route}`);
    const last = page.getByRole("button", { name: "지도 대체 보기" });
    await expect(last).toBeVisible();
    const box = await last.boundingBox();
    expect((box?.x ?? 0) + (box?.width ?? 999), route).toBeLessThanOrEqual(320);
  }
});
