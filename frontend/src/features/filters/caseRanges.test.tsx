/**
 * craft-study S2: quick ranges anchored on the case's events. Regression: the old presets
 * (오늘 · 최근 1 / 7 / 30일) ended at the clock, so on a past case (events 2026-10-18 … 26, opened
 * 2026-11-29) every one of them selected zero events.
 */
import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { useGridLocalStore } from "../grid/adapter";
import { makeRef, makeRow } from "../grid/columns/common";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import type { TimelineHistogramPayload } from "../views/histogram";
import { caseRanges, cursorLabel, cursorRange, isRange } from "./caseRanges";
import { FilterBar } from "./FilterBar";
import { EMPTY_FILTERS, rowMatchesFilters, timeRangeText } from "./filterModel";
import { useFilterStore } from "./filterStore";

const HOUR = 3_600_000;
/** The synthetic case: events 2026-10-18 08:02 KST … 2026-10-26 23:30 KST, busiest on 10-22. */
const EVENTS: readonly string[] = [
  "2026-10-17T23:02:48Z",
  ...Array.from({ length: 5 }, () => "2026-10-22T05:10:00Z"),
  ...Array.from({ length: 3 }, () => "2026-10-22T06:20:00Z"),
  "2026-10-24T01:00:00Z",
  "2026-10-24T01:30:00Z",
  "2026-10-26T14:30:00Z",
];

/**
 * Server buckets over the events, as GET …/timeline-histogram returns them: hourly by default, or
 * `width` ms from `origin` (the server widens odd spans to buckets like 301 s).
 */
function histogramOf(events: readonly string[], width = HOUR, origin?: number): TimelineHistogramPayload {
  const times = events.map((at) => Date.parse(at));
  const start = origin ?? Math.floor(Math.min(...times) / width) * width;
  const end = Math.max(...times);
  const buckets: TimelineHistogramPayload["buckets"] = [];
  for (let at = start, index = 0; at <= end; at += width, index += 1) {
    const count = times.filter((t) => t >= at && t < at + width).length;
    buckets.push({
      index,
      start: new Date(at).toISOString(),
      end: new Date(at + width).toISOString(),
      count,
      by_source: count ? { artifacts: count } : {},
    });
  }
  return {
    total_events: events.length,
    parsed_events: events.length,
    unparsed_events: 0,
    bucket_seconds: width / 1000,
    bucket_count: buckets.length,
    range_start: buckets[0]?.start ?? null,
    range_end: buckets.at(-1)?.end ?? null,
    sources: [{ name: "artifacts", count: events.length }],
    buckets,
  };
}

const rowsOf = (events: readonly string[]): GridRow[] =>
  events.map((timestamp, index) =>
    makeRow(makeRef("timeline", `/events/${index}`), { title: `e${index}`, timestamp }),
  );
const rows = rowsOf(EVENTS);
const selected = (from: string | undefined, to: string | undefined, list: readonly GridRow[] = rows) =>
  list.filter((row) => rowMatchesFilters(row, { ...EMPTY_FILTERS, from, to }, "Asia/Seoul")).length;

describe("caseRanges", () => {
  it("names the case span, the busiest / first / last day and each active day, in the display zone", () => {
    const { ranges, days, total } = caseRanges(histogramOf(EVENTS), "Asia/Seoul");
    expect(total).toBe(EVENTS.length);
    expect(ranges.map((r) => [r.label, r.detail, r.count])).toEqual([
      ["사건 전체", "10-18 (일) – 10-26 (월)", 12],
      ["가장 붐빈 날", "10-22 (목)", 8],
      ["첫 활동 날", "10-18 (일)", 1],
      ["마지막 활동 날", "10-26 (월)", 1],
    ]);
    // KST days: 10-22 00:00 KST = 10-21 15:00Z; the `to` minute covers the day's last minute.
    expect(ranges[1]).toMatchObject({ from: "2026-10-21T15:00Z", to: "2026-10-22T14:59Z" });
    expect(days.map((d) => [d.label, d.count])).toEqual([
      ["10-18 (일)", 1],
      ["10-22 (목)", 8],
      ["10-24 (토)", 2],
      ["10-26 (월)", 1],
    ]);
    // Every range selects exactly the events it counts.
    for (const range of [...ranges, ...days]) expect(selected(range.from, range.to)).toBe(range.count);
  });

  it("one active day: only 사건 전체; no events: nothing", () => {
    const one = caseRanges(histogramOf(["2026-10-22T05:10:00Z", "2026-10-22T06:20:00Z"]), "utc");
    expect(one.ranges.map((r) => r.label)).toEqual(["사건 전체"]);
    expect(caseRanges(undefined, "utc")).toEqual({ ranges: [], days: [], total: 0, unit: "day" });
  });

  it("labels both occurrences of a repeated midnight with their own offsets", () => {
    const tz = "Asia/Amman";
    const events = ["2021-10-28T21:58:00Z", "2021-10-28T22:00:00Z"];
    const { ranges, unit } = caseRanges(histogramOf(events, 300_000), tz);
    expect(unit).toBe("range");
    expect(ranges.find((r) => r.id === "first")?.detail).toBe("10-29 00:55 ~ 00:59 UTC+03:00");
    expect(ranges.find((r) => r.id === "last")?.detail).toBe("10-29 00:00 ~ 00:04 UTC+02:00");
    const whole = ranges[0];
    expect(timeRangeText(whole?.from, whole?.to, tz)).toBe("2021-10-29 00:55 UTC+03:00 ~ 00:04 UTC+02:00");
    expect(selected(whole?.from, whole?.to, rowsOf(events))).toBe(2);
  });

  it("odd-width server buckets keep their exact edges: a range selects exactly what it counts", () => {
    // 301 s buckets; one crosses UTC midnight, so the bars are the server buckets themselves.
    // The busiest bucket starts at 00:04:33 — a minute bound would pull in the 00:04:32 event.
    const events = [
      "2026-10-21T22:00:00Z",
      "2026-10-22T00:04:32Z",
      "2026-10-22T00:04:33Z",
      "2026-10-22T00:04:34Z",
      "2026-10-22T18:00:00Z",
    ];
    const origin = Date.parse("2026-10-22T00:04:33Z") - 25 * 301_000;
    const { ranges, days, unit } = caseRanges(histogramOf(events, 301_000, origin), "utc");
    expect(unit).toBe("range");
    expect(days).toEqual([]);
    const busiest = ranges.find((r) => r.id === "busiest");
    expect(busiest?.count).toBe(2);
    // The bucket's last whole second as a second-precision `to`: the server includes that entire
    // second (no fraction of 00:09:33 dropped), nothing past it.
    expect(busiest).toMatchObject({ from: "2026-10-22T00:04:33.000Z", to: "2026-10-22T00:09:33Z" });
    expect(busiest?.detail).toBe("10-22 00:04:33 ~ 00:09:33 UTC");
    for (const range of ranges) expect(selected(range.from, range.to, rowsOf(events))).toBe(range.count);
  });

  it("cursor ± spans are exact instants, labelled with the zone at that instant", () => {
    const at = Date.parse("2026-10-22T05:10:27Z");
    const five = cursorRange(at, 5 * 60_000);
    expect(five).toEqual({ from: "2026-10-22T05:05:27.000Z", to: "2026-10-22T05:15:27.000Z" });
    const around = rowsOf(["2026-10-22T05:05:10Z", "2026-10-22T05:10:27Z", "2026-10-22T05:15:40Z"]);
    expect(selected(five.from, five.to, around)).toBe(1);
    // New York's repeated hour: the same wall clock, two zones.
    expect(cursorLabel(Date.parse("2026-11-01T05:30:00Z"), "America/New_York")).toBe("11-01 01:30:00 EDT");
    expect(cursorLabel(Date.parse("2026-11-01T06:30:00Z"), "America/New_York")).toBe("11-01 01:30:00 EST");
  });

  it("the 시간 chip shows seconds for a range off whole minutes, each end as far as it reaches", () => {
    const tz = "Asia/Seoul";
    expect(timeRangeText("2026-10-22T05:05:27.000Z", "2026-10-22T05:15:27.000Z", tz)).toBe(
      "2026-10-22 14:05:27 ~ 14:15:27 KST",
    );
    // Only the end edited to a minute: it covers that whole minute.
    expect(timeRangeText("2026-10-22T05:05:27.000Z", "2026-10-22T05:16Z", tz)).toBe(
      "2026-10-22 14:05:27 ~ 14:16:59 KST",
    );
    // Whole minutes (and a brush's `…:59.999Z` end) stay minutes.
    expect(timeRangeText("2026-10-21T15:00Z", "2026-10-22T14:59Z", tz)).toBe("2026-10-22 00:00 ~ 23:59 KST");
    expect(timeRangeText("2026-10-21T15:00:00.000Z", "2026-10-22T14:59:59.999Z", tz)).toBe(
      "2026-10-22 00:00 ~ 23:59 KST",
    );
  });

  it("isRange compares what the bounds select, at the precision each `to` is written in", () => {
    const day = { from: "2026-10-21T15:00Z", to: "2026-10-22T14:59Z" };
    expect(isRange("2026-10-21T15:00:00.000Z", "2026-10-22T14:59Z", day)).toBe(true);
    // A shared link ending at the minute's first millisecond selects less than the whole minute.
    expect(isRange("2026-10-21T15:00Z", "2026-10-22T14:59:00.000Z", day)).toBe(false);
    expect(isRange(undefined, "2026-10-22T14:59Z", day)).toBe(false);
  });
});

describe("조건 panel quick ranges on a past case", () => {
  beforeEach(() => {
    // Opened 2026-11-29, a month after the last event: "now"-anchored ranges would be empty.
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-11-29T01:00:00Z"));
    const hash = "#/case/r1/timeline?tz=Asia%2FSeoul";
    window.location.hash = hash;
    useAppStore.setState({ route: parseHash(hash) });
    useFilterStore.setState({ filters: EMPTY_FILTERS, report: null });
    useGridLocalStore.setState({ focusedRow: null, focusedRowKey: null });
    installFetch({ "timeline-histogram": () => jsonResponse(histogramOf(EVENTS)) });
  });
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    useGridLocalStore.setState({ focusedRow: null, focusedRowKey: null });
    window.location.hash = "";
  });

  const openPanel = async () => {
    renderWithClient(
      <FilterBar filterRef={{ current: null }} query="" onQuery={() => {}} onReturnToGrid={() => {}} />,
    );
    fireEvent.click(screen.getByTestId("filter-popover-button"));
    const group = within(screen.getByRole("dialog", { name: "조건" })).getByRole("group", {
      name: "시간 범위",
    });
    await within(group).findByRole("button", { name: /^사건 전체/ });
    return group;
  };

  it("every quick range the panel offers selects at least one event of the case", async () => {
    const group = await openPanel();
    const quick = within(group)
      .getAllByRole("button")
      .filter((button) => button.hasAttribute("aria-pressed") && !(button as HTMLButtonElement).disabled);
    expect(quick.length).toBeGreaterThan(0);
    for (const button of quick) {
      act(() => useFilterStore.getState().patchFilters({ from: undefined, to: undefined }));
      fireEvent.click(button);
      const { from, to } = useFilterStore.getState().filters;
      // Named per button so a failure says which range came back empty.
      const name = button.getAttribute("aria-label") ?? button.textContent;
      expect({ name, selected: selected(from, to) }).not.toEqual({ name, selected: 0 });
    }
  });

  it("a range is pressed while applied; a second press clears it; the chip names the zone", async () => {
    const group = await openPanel();
    const busiest = within(group).getByRole("button", { name: /^가장 붐빈 날 10-22/ });
    fireEvent.click(busiest);
    expect(useFilterStore.getState().filters).toMatchObject({
      from: "2026-10-21T15:00Z",
      to: "2026-10-22T14:59Z",
    });
    await waitFor(() => expect(busiest.getAttribute("aria-pressed")).toBe("true"));
    // The day chip of 10-22 is the same range: pressed too.
    expect(within(group).getByRole("button", { name: "10-22 (목) 8건" }).getAttribute("aria-pressed")).toBe(
      "true",
    );
    expect(screen.getByRole("button", { name: "시간 2026-10-22 00:00 ~ 23:59 KST 조건 제거" })).toBeTruthy();
    fireEvent.click(busiest);
    expect(useFilterStore.getState().filters.from).toBeUndefined();
  });

  const focus = (row: GridRow | null) =>
    act(() => useGridLocalStore.setState({ focusedRow: row, focusedRowKey: row?.rowKey ?? null }));
  const cursorGroup = (group: HTMLElement) => within(group).getByRole("group", { name: "커서 행 기준 범위" });
  const spanButton = (group: HTMLElement, label: string) =>
    within(cursorGroup(group)).getByRole("button", { name: `커서 행 ${label}` }) as HTMLButtonElement;

  it("커서 ± needs a focused row with a time; then it narrows around that row", async () => {
    const group = await openPanel();
    expect(spanButton(group, "±5분").disabled).toBe(true);
    focus(rows[1] ?? null);
    expect(cursorGroup(group).textContent).toContain("커서 10-22 14:10:00 KST ±");
    fireEvent.click(spanButton(group, "±1시간"));
    expect(useFilterStore.getState().filters).toMatchObject({
      from: "2026-10-22T04:10:00.000Z",
      to: "2026-10-22T06:10:00.000Z",
    });
    // 05:10 ×5 inside, 06:20 outside.
    const { from, to } = useFilterStore.getState().filters;
    expect(selected(from, to)).toBe(5);
    // Exact instants: the chip names the seconds, so it never claims rows of the edge minutes.
    expect(
      screen.getByRole("button", { name: "시간 2026-10-22 13:10:00 ~ 15:10:00 KST 조건 제거" }),
    ).toBeTruthy();
  });

  it("the cursor range stays pressed when the narrowed list moves the cursor; a second press clears", async () => {
    const group = await openPanel();
    focus(rows[1] ?? null);
    fireEvent.click(spanButton(group, "±5분"));
    // The list refreshed and its focus clamped to another row (06:20).
    focus(rows[7] ?? null);
    await waitFor(() => expect(spanButton(group, "±5분").getAttribute("aria-pressed")).toBe("true"));
    expect(cursorGroup(group).textContent).toContain("커서 10-22 15:20:00 KST ±");
    expect(cursorGroup(group).textContent).toContain("적용 중: 10-22 14:10:00 KST 기준");
    fireEvent.click(spanButton(group, "±5분"));
    expect(useFilterStore.getState().filters.from).toBeUndefined();
  });

  it("another span narrows around the live cursor, not the one the last range was applied to", async () => {
    const group = await openPanel();
    focus(rows[1] ?? null);
    fireEvent.click(spanButton(group, "±5분"));
    focus(rows[7] ?? null);
    fireEvent.click(spanButton(group, "±1시간"));
    expect(useFilterStore.getState().filters).toMatchObject({
      from: "2026-10-22T05:20:00.000Z",
      to: "2026-10-22T07:20:00.000Z",
    });
  });

  it("a cursor range restored from the URL (reload) is pressed on the live cursor and clears", async () => {
    // Applied before a reload: only the URL bounds are left; the grid's cursor is the same row.
    act(() =>
      useFilterStore.getState().patchFilters(cursorRange(Date.parse("2026-10-24T01:00:00Z"), 300_000)),
    );
    const group = await openPanel();
    focus(rows[9] ?? null);
    await waitFor(() => expect(spanButton(group, "±5분").getAttribute("aria-pressed")).toBe("true"));
    // The examiner then moves the cursor to another row: the press still clears the range.
    focus(rows[10] ?? null);
    expect(spanButton(group, "±5분").getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(spanButton(group, "±5분"));
    expect(useFilterStore.getState().filters.from).toBeUndefined();
  });

  it("no cursor from a row the grid no longer names, or from a wall clock of undetermined zone", async () => {
    const group = await openPanel();
    // An empty list clears the focus key but keeps the last row object (maybe another case's).
    act(() => useGridLocalStore.setState({ focusedRow: rows[1] ?? null, focusedRowKey: null }));
    expect(spanButton(group, "±5분").disabled).toBe(true);
    const wallClock = makeRow(
      makeRef("timeline", "/events/usb"),
      { title: "USB 설치", timestamp: "2026-10-22T05:10:00" },
      { tsZone: "local-unknown" },
    );
    focus(wallClock);
    expect(spanButton(group, "±5분").disabled).toBe(true);
    expect(spanButton(group, "±5분").title).toContain("시간대가 정해지지 않은 현지 시각");
  });

  it("asks for the time-condition population and says how many zone-undetermined events it left out", async () => {
    const calls = installFetch({
      "timeline-histogram": () => jsonResponse({ ...histogramOf(EVENTS), zone_undetermined_events: 4 }),
    });
    const group = await openPanel();
    expect(calls.map((call) => call.url)).toContain("/api/runs/r1/timeline-histogram?instants=1");
    expect(within(group).getByTestId("quick-undetermined").textContent).toContain(
      "현지 시각 4건은 시간 범위에 들지 않습니다",
    );
    // 사건 전체 counts what the list will hold (the zone-undetermined 4 are not in it).
    expect(
      within(group)
        .getByRole("button", { name: /^사건 전체/ })
        .getAttribute("aria-label"),
    ).toContain(`${EVENTS.length}건`);
  });
});

describe("조건 panel outside the timeline listing", () => {
  // Files, documents, artifacts … filter on their own row times, which the timeline's days do not
  // describe (review #122 P1: 사건 전체 emptied files 9 → 0): only the cursor spans are offered.
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    useGridLocalStore.setState({ focusedRow: null, focusedRowKey: null });
    window.location.hash = "";
  });

  // The explorers that mount the 조건 panel (the registry explorer has its own key pane).
  for (const collection of ["files", "docs", "artifacts", "search", "analysis", "indicators"]) {
    it(`${collection}: no 사건 기간 ranges or day chips, no histogram request, the reason instead`, () => {
      const hash = `#/case/r1/${collection}`;
      window.location.hash = hash;
      useAppStore.setState({ route: parseHash(hash) });
      useFilterStore.setState({ filters: EMPTY_FILTERS, report: null });
      const calls = installFetch({ "timeline-histogram": () => jsonResponse(histogramOf(EVENTS)) });
      renderWithClient(
        <FilterBar filterRef={{ current: null }} query="" onQuery={() => {}} onReturnToGrid={() => {}} />,
      );
      fireEvent.click(screen.getByTestId("filter-popover-button"));
      const group = within(screen.getByRole("dialog", { name: "조건" })).getByRole("group", {
        name: "시간 범위",
      });
      expect(within(group).queryByRole("group", { name: "사건 기간" })).toBeNull();
      expect(within(group).queryByRole("group", { name: "활동 있는 날짜" })).toBeNull();
      expect(group.textContent).toContain("타임라인 목록에서 씁니다");
      expect(within(group).getByRole("group", { name: "커서 행 기준 범위" })).toBeTruthy();
      expect(calls.some((call) => call.url.includes("timeline-histogram"))).toBe(false);
    });
  }
});
