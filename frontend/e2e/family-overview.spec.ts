import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";

// craft-study S1 (review #125): the 계열 개요 bars stay inside their column (merged spans when it
// is narrow) and read at 3:1, a long count keeps one line, 결과 없는 계열 counts what the tree hides,
// and 타임라인에서 보기 opens that family's events of the span — the timeline total is the bar's count.
const TOKEN = "e2e-token";
const HEADERS = { "X-RapidTriage-Token": TOKEN };

let runId = "";
let sampleDir = "";

test.beforeAll(async ({ request }) => {
  sampleDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-family-overview-"));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: sampleDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  runId = ((await response.json()) as { run?: { run_id?: string } }).run?.run_id ?? "";
  expect(runId).not.toBe("");
});

const HOUR = 3_600_000;
const START = Date.parse("2026-01-01T00:00:00Z");

/**
 * A long synthetic case for `group=kind`: 240 six-hour buckets (60 days) that cross KST midnight,
 * so the axis is 240 range bars (the review's 50–60-day case). 브라우저 varies bucket to bucket
 * (non-peak bars), 파일 is 300,447 events, 문서 has its 5 events in the very last bucket.
 */
function wideHistogram() {
  const buckets = Array.from({ length: 240 }, (_, index) => {
    const bySource: Record<string, number> = { browser: 1 + (index % 7) };
    if (index < 149) bySource.files = 3;
    if (index === 100) bySource.files = 300_003;
    if (index === 239) bySource.docs = 5;
    return {
      index,
      start: new Date(START + index * 6 * HOUR).toISOString(),
      end: new Date(START + (index + 1) * 6 * HOUR).toISOString(),
      count: Object.values(bySource).reduce((sum, value) => sum + value, 0),
      by_source: bySource,
    };
  });
  const total = buckets.reduce((sum, bucket) => sum + bucket.count, 0);
  return {
    total_events: total,
    parsed_events: total,
    unparsed_events: 0,
    zone_undetermined_events: 0,
    bucket_seconds: 6 * 3600,
    bucket_count: buckets.length,
    range_start: buckets[0]?.start,
    range_end: buckets.at(-1)?.end,
    sources: [],
    group: "kind",
    other_sources: [],
    buckets,
  };
}

async function openIntake(
  page: Page,
  tz: string,
  { mode, wide, run = runId }: { mode?: string; wide?: boolean; run?: string } = {},
) {
  if (wide)
    await page.route(/\/timeline-histogram\?group=kind&instants=1$/, (route) =>
      route.fulfill({ json: wideHistogram() }),
    );
  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  if (mode) {
    await page.evaluate((next) => window.localStorage.setItem("rapidtriage.v2.theme", next), mode);
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
  }
  await page.evaluate(
    (next) => {
      window.location.hash = next;
    },
    `#/case/${run}/intake?tz=${encodeURIComponent(tz)}`,
  );
  const section = page.getByTestId("dash-families");
  await expect(section.getByTestId("dash-family").first()).toBeVisible();
  if (wide) await expect(section.getByTestId("dash-family")).toHaveCount(3);
  return section;
}

const SIZES: ReadonlyArray<readonly [number, number]> = [
  [1440, 900],
  [390, 844],
];
for (const [width, height] of SIZES) {
  test(`S1 family bars stay inside their column (${width})`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    // 240 range bars: past the column's room at both widths (~168 at 1440, ~110 at 390).
    const section = await openIntake(page, "Asia/Seoul", { wide: true });
    const rows = await section.evaluate((root) =>
      [...root.querySelectorAll("[data-testid=dash-family]")].map((row) => {
        const bars = row.querySelector(".dash-family-bars") as HTMLElement;
        const edge = bars.getBoundingClientRect().right;
        const drawn = [...bars.querySelectorAll(".dash-family-bar")];
        const lastDrawn = drawn.filter((bar) => bar.getBoundingClientRect().height > 0).at(-1);
        return {
          name: row.querySelector(".dash-family-name")?.textContent,
          // How far the last bar slot and the last drawn bar end past the column (> 0: cut or over).
          lastSlot: Math.round((drawn.at(-1)?.getBoundingClientRect().right ?? 0) - edge),
          lastDrawn: Math.round(
            (lastDrawn?.getBoundingClientRect().right ?? Number.POSITIVE_INFINITY) - edge,
          ),
        };
      }),
    );
    expect(rows.map((row) => row.name)).toEqual(["파일", "브라우저", "문서"]);
    for (const row of rows) {
      expect(row.lastSlot, `${row.name} last bar slot`).toBeLessThanOrEqual(0);
      // 문서's only bar is the case's last span: it must be drawn, not cut off.
      expect(row.lastDrawn, `${row.name} last drawn bar`).toBeLessThanOrEqual(0);
    }
  });
}

// A six-digit count stays on one line inside its own cell (P3-4: the 3rem column wrapped "2,220건"
// and let "300,447건" spill into the bars).
test("S1 a family's six-digit count keeps one line in its cell", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const section = await openIntake(page, "Asia/Seoul", { wide: true });
  const count = section.locator(".dash-family-count").first();
  await expect(count).toHaveText("300,447건");
  const fit = await count.evaluate((cell) => {
    const style = getComputedStyle(cell);
    const line = Number.parseFloat(style.lineHeight) || Number.parseFloat(style.fontSize) * 1.5;
    return {
      oneLine: cell.getBoundingClientRect().height < line * 1.5,
      inside: cell.scrollWidth <= cell.clientWidth,
    };
  });
  expect(fit).toEqual({ oneLine: true, inside: true });
});

test("S1 결과 없는 계열 counts the families the evidence tree hides as empty", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const section = await openIntake(page, "Asia/Seoul");
  const summary = section.locator(".dash-family-empty summary");
  await expect(summary).toContainText("결과 없는 계열");
  const dashboard = /결과 없는 계열 ([\d,]+)/.exec((await summary.textContent()) ?? "")?.[1];
  const toggle = page.getByRole("button", { name: /^결과 없는 계열 [\d,]+개 (표시|숨김)$/ });
  const tree = /([\d,]+)개/.exec((await toggle.textContent()) ?? "")?.[1];
  expect(dashboard).toBeDefined();
  expect(dashboard).toBe(tree);
});

// Every drawn bar, not only each row's peak, reads at >= 3:1 on the surface under it (WCAG 1.4.11;
// review #125 P3-2: the non-peak bars' opacity .55 left light 2.38:1 and dim 2.51:1).
for (const mode of ["light", "dim", "dark", "cvd", "hc-dark", "hc-light"]) {
  test(`S1 family bars read at 3:1 on their surface (${mode})`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    const section = await openIntake(page, "Asia/Seoul", { mode, wide: true });
    const ratios = await section.evaluate((root) => {
      const rgba = (css: string) => {
        const parts = (css.match(/[\d.]+/g) ?? []).map(Number);
        const scale = css.startsWith("color(") ? 255 : 1;
        return { rgb: parts.slice(0, 3).map((v) => v * scale), alpha: parts[3] ?? 1 };
      };
      const luminance = (rgb: number[]) => {
        const [r, g, b] = rgb.map((v) => {
          const c = v / 255;
          return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
        });
        return 0.2126 * (r ?? 0) + 0.7152 * (g ?? 0) + 0.0722 * (b ?? 0);
      };
      return [...root.querySelectorAll<HTMLElement>(".dash-family-bar")]
        .filter((bar) => bar.getBoundingClientRect().height > 0)
        .map((bar) => {
          const fill = rgba(getComputedStyle(bar).backgroundColor);
          // The bar's own alpha times its and its ancestors' opacity, down to the first painted surface.
          let alpha = fill.alpha;
          let surface = [255, 255, 255];
          for (let node: HTMLElement | null = bar; node; node = node.parentElement) {
            const style = getComputedStyle(node);
            const bg = rgba(style.backgroundColor);
            if (node !== bar && bg.alpha > 0) {
              surface = bg.rgb;
              break;
            }
            alpha *= Number(style.opacity);
          }
          const seen = fill.rgb.map((v, i) => v * alpha + (surface[i] ?? 0) * (1 - alpha));
          const [hi, lo] = [luminance(seen), luminance(surface)].sort((a, b) => b - a);
          return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
        });
    });
    expect(ratios.length).toBeGreaterThan(1);
    expect(Math.min(...ratios)).toBeGreaterThanOrEqual(3);
  });
}

test("S1 타임라인에서 보기 opens that family's events of its busiest span", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const section = await openIntake(page, "Asia/Seoul");
  const row = section.getByTestId("dash-family").first();
  const label = (await row.locator(".dash-family-bars").getAttribute("aria-label")) ?? "";
  const expected = /([\d,]+)건$/.exec(label)?.[1] ?? "";
  expect(expected).not.toBe("");
  const sent = page.waitForRequest((req) => /\/timeline\?.*family=/.test(req.url()));
  await row.getByRole("button", { name: /타임라인에서 보기/ }).click();
  await sent;
  await expect(page).toHaveURL(/family=/);
  await expect(page.getByTestId("grid-footer-total")).toHaveText(`총 ${expected}건`);
});

test("S2 quick ranges disclose case-wide counts while retaining the chosen family", async ({
  page,
  request,
}) => {
  const base = mkdtempSync(join(tmpdir(), "rt-v2-e2e-filtered-case-ranges-"));
  try {
    const root = join(base, "evidence");
    // The stock sample contains only browser timeline events. Add a separate family.
    cpSync(join(sampleDir, "evidence"), root, { recursive: true });
    const logs = join(root, "Windows", "System32", "winevt", "Logs");
    mkdirSync(logs, { recursive: true });
    writeFileSync(
      join(logs, "events.xml"),
      `<Events><Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
      <EventID>4624</EventID><TimeCreated SystemTime="2026-04-24T09:31:00Z"/>
      <EventRecordID>1</EventRecordID><Channel>Security</Channel></System></Event></Events>`,
    );
    const response = await request.post("/api/runs", {
      headers: HEADERS,
      data: { root, mode: "fraud", output_dir: join(base, "run"), read_only: true, wait: true },
    });
    expect(response.status(), await response.text()).toBe(202);
    const { run_id: run } = (await response.json()) as { run_id: string };
    await checkFilteredQuickRanges(page, run);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

async function checkFilteredQuickRanges(page: Page, run: string) {
  await page.setViewportSize({ width: 1440, height: 900 });
  const section = await openIntake(page, "Asia/Seoul", { run });
  const family = section
    .getByTestId("dash-family")
    .filter({ has: page.getByText("브라우저", { exact: true }) });
  await family.getByRole("button", { name: /타임라인에서 보기/ }).click();
  await expect(page).toHaveURL(/family=/);
  const initial = new URLSearchParams(new URL(page.url()).hash.split("?")[1]);
  const familyFilter = initial.get("family");
  expect(familyFilter).toBeTruthy();
  await page.getByTestId("filter-popover-button").first().click();
  const group = page.getByRole("dialog", { name: "조건" }).getByRole("group", { name: "시간 범위" });
  const whole = group.getByRole("button", { name: /^사건 전체/ });
  const caseCount = /([\d,]+)건$/.exec((await whole.getAttribute("aria-label")) ?? "")?.[1];
  expect(caseCount).toBeDefined();
  const rangeResponse = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname.endsWith("/timeline") && url.searchParams.get("family") === familyFilter;
  });
  await whole.click();
  expect((await rangeResponse).ok()).toBe(true);
  await expect
    .poll(() => new URLSearchParams(new URL(page.url()).hash.split("?")[1]).get("family"))
    .toBe(familyFilter);
  const total = page.getByTestId("grid-footer-total");
  await expect(total).toHaveText(/^총 [\d,]+건$/);
  await expect(total).not.toHaveText(`총 ${caseCount}건`);
  await expect(
    group.getByText("빠른 범위의 건수는 모든 계열 기준입니다. 목록에는 계열 조건이 유지됩니다."),
  ).toBeVisible();
}
