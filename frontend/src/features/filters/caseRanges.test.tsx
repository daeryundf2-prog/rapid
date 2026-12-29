/**
 * WHY: Wall-clock presets returned no evidence when a case was opened a month after its last event.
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
import { serverConditionParams, timeWindow } from "./rowConditions";

const HOUR = 3_600_000;
const EVENTS: readonly string[] = [
  "2026-10-17T23:02:48Z",
  ...Array.from({ length: 5 }, () => "2026-10-22T05:10:00Z"),
  ...Array.from({ length: 3 }, () => "2026-10-22T06:20:00Z"),
  "2026-10-24T01:00:00Z",
  "2026-10-24T01:30:00Z",
  "2026-10-26T14:30:00Z",
];

/**
 * WHY: Mirror the histogram schema's bucket widths, including non-minute widths such as 301 s.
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
    expect(ranges[1]).toMatchObject({ from: "2026-10-21T15:00Z", to: "2026-10-22T14:59Z" });
    expect(days.map((d) => [d.label, d.count])).toEqual([
      ["10-18 (일)", 1],
      ["10-22 (목)", 8],
      ["10-24 (토)", 2],
      ["10-26 (월)", 1],
    ]);
    for (const range of [...ranges, ...days]) expect(selected(range.from, range.to)).toBe(range.count);
  });

  it("one active day: only 사건 전체; no events: nothing", () => {
    const one = caseRanges(histogramOf(["2026-10-22T05:10:00Z", "2026-10-22T06:20:00Z"]), "utc");
    expect(one.ranges.map((r) => r.label)).toEqual(["사건 전체"]);
    expect(caseRanges(undefined, "utc")).toEqual({ ranges: [], days: [], total: 0, unit: "day" });
  });

  it("odd-width server buckets keep their exact edges: a range selects exactly what it counts", () => {
    // WHY: A 301 s bucket crosses UTC midnight; rounding the following start to a minute would include the previous bucket's 00:04:32 timestamp.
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
    // WHY: Second precision includes fractional timestamps in the bucket's last second without including the next second.
    expect(busiest).toMatchObject({ from: "2026-10-22T00:04:33.000Z", to: "2026-10-22T00:09:33Z" });
    for (const range of ranges) expect(selected(range.from, range.to, rowsOf(events))).toBe(range.count);
  });

  it("a day bar crossing the histogram's 1980 / 2100 plot window opens only the rows it counts", () => {
    // WHY: The histogram excludes timestamps outside [1980-01-01Z, 2100-01-01Z); the KST 1980-01-01 day opens at 1979-12-31T15:00Z.
    const listed = ["1979-12-31T20:00:00Z", "1980-01-01T03:00:00Z", "1980-01-01T05:00:00Z"];
    const plotted = {
      ...histogramOf(listed.slice(1)),
      plot_start: "1980-01-01T00:00:00+00:00",
      plot_end: "2100-01-01T00:00:00+00:00",
    };
    const [whole] = caseRanges(plotted, "Asia/Seoul").ranges;
    expect(whole).toMatchObject({ count: 2, from: "1980-01-01T00:00Z", to: "1980-01-01T14:59Z" });
    expect(selected(whole?.from, whole?.to, rowsOf(listed))).toBe(2);
    const late = ["2099-12-31T20:00:00Z", "2100-01-01T03:00:00Z"];
    const [last] = caseRanges(
      { ...histogramOf(late.slice(0, 1)), plot_end: plotted.plot_end },
      "Asia/Seoul",
    ).ranges;
    expect(last).toMatchObject({ count: 1, to: "2099-12-31T23:59Z" });
    expect(selected(last?.from, last?.to, rowsOf(late))).toBe(1);
  });

  it("cursor ± spans are exact instants, labelled with the zone at that instant", () => {
    const at = Date.parse("2026-10-22T05:10:27Z");
    const five = cursorRange(at, 5 * 60_000);
    expect(five).toEqual({ from: "2026-10-22T05:05:27.000Z", to: "2026-10-22T05:15:27.000Z" });
    const around = rowsOf(["2026-10-22T05:05:10Z", "2026-10-22T05:10:27Z", "2026-10-22T05:15:40Z"]);
    expect(selected(five.from, five.to, around)).toBe(1);
    // WHY: During New York's repeated hour the same wall clock identifies two timestamps with different offsets.
    expect(cursorLabel(Date.parse("2026-11-01T05:30:00Z"), "America/New_York")).toBe("11-01 01:30:00 EDT");
    expect(cursorLabel(Date.parse("2026-11-01T06:30:00Z"), "America/New_York")).toBe("11-01 01:30:00 EST");
  });

  it("cursor ± sends the server the whole final millisecond of a FILETIME row at +span", () => {
    // WHY: FILETIME timestamps carry 100 ns digits; `…05:00.1234567Z` falls inside the cursor's last millisecond.
    const at = Date.parse("2026-01-01T10:00:00.1234567Z");
    const range = cursorRange(at, 5 * 60_000);
    const params = serverConditionParams(range, "UTC", { time: true, geo: false, timeline: true });
    expect(params).toEqual({ from: "2026-01-01T09:55:00.123Z", to: "2026-01-01T10:05:00.123999Z" });
    expect(timeWindow(range.from, range.to).until).toBe(Date.parse("2026-01-01T10:05:00.124Z"));
  });

  it("names both zones across clock changes", () => {
    const tz = "America/New_York";
    expect(timeRangeText("2025-11-02T05:45Z", "2025-11-02T06:15Z", tz)).toBe(
      "2025-11-02 01:45 EDT ~ 01:15 EST",
    );
    expect(timeRangeText("2025-03-09T06:45Z", "2025-03-09T07:15Z", tz)).toBe(
      "2025-03-09 01:45 EST ~ 03:15 EDT",
    );
  });

  it("the 시간 chip shows seconds for a range off whole minutes, each end as far as it reaches", () => {
    const tz = "Asia/Seoul";
    expect(timeRangeText("2026-10-22T05:05:27.000Z", "2026-10-22T05:15:27.000Z", tz)).toBe(
      "2026-10-22 14:05:27 ~ 14:15:27 KST",
    );
    expect(timeRangeText("2026-10-22T05:05:27.000Z", "2026-10-22T05:16Z", tz)).toBe(
      "2026-10-22 14:05:27 ~ 14:16:59 KST",
    );
    expect(timeRangeText("2026-10-21T15:00Z", "2026-10-22T14:59Z", tz)).toBe("2026-10-22 00:00 ~ 23:59 KST");
    expect(timeRangeText("2026-10-21T15:00:00.000Z", "2026-10-22T14:59:59.999Z", tz)).toBe(
      "2026-10-22 00:00 ~ 23:59 KST",
    );
  });

  it("isRange compares what the bounds select, at the precision each `to` is written in", () => {
    const day = { from: "2026-10-21T15:00Z", to: "2026-10-22T14:59Z" };
    expect(isRange("2026-10-21T15:00:00.000Z", "2026-10-22T14:59Z", day)).toBe(true);
    // WHY: A shared-link timestamp with millisecond precision selects less than the same minute-precision bound.
    expect(isRange("2026-10-21T15:00Z", "2026-10-22T14:59:00.000Z", day)).toBe(false);
    expect(isRange(undefined, "2026-10-22T14:59Z", day)).toBe(false);
  });
});

describe("조건 panel quick ranges on a past case", () => {
  beforeEach(() => {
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
    const { from, to } = useFilterStore.getState().filters;
    expect(selected(from, to)).toBe(5);
    expect(
      screen.getByRole("button", { name: "시간 2026-10-22 13:10:00 ~ 15:10:00 KST 조건 제거" }),
    ).toBeTruthy();
  });

  it("the cursor range stays pressed when the narrowed list moves the cursor; a second press clears", async () => {
    const group = await openPanel();
    focus(rows[1] ?? null);
    fireEvent.click(spanButton(group, "±5분"));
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
    // WHY: After reload only URL timestamps remain; the live cursor is needed to recover the anchor.
    act(() =>
      useFilterStore.getState().patchFilters(cursorRange(Date.parse("2026-10-24T01:00:00Z"), 300_000)),
    );
    const group = await openPanel();
    focus(rows[9] ?? null);
    await waitFor(() => expect(spanButton(group, "±5분").getAttribute("aria-pressed")).toBe("true"));
    focus(rows[10] ?? null);
    expect(spanButton(group, "±5분").getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(spanButton(group, "±5분"));
    expect(useFilterStore.getState().filters.from).toBeUndefined();
  });

  it("no cursor from a row the grid no longer names, or from a wall clock of undetermined zone", async () => {
    const group = await openPanel();
    // WHY: A cleared row identity invalidates the retained row object, which may be from another case.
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
      "현지 시각 4건은 위 건수에서 뺐습니다",
    );
    expect(
      within(group)
        .getByRole("button", { name: /^사건 전체/ })
        .getAttribute("aria-label"),
    ).toContain(`${EVENTS.length}건`);
  });
});

describe("조건 panel outside the timeline listing", () => {
  // WHY: Those collections filter their own timestamps; timeline-derived bounds emptied the files list in #122.
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    useGridLocalStore.setState({ focusedRow: null, focusedRowKey: null });
    window.location.hash = "";
  });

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
