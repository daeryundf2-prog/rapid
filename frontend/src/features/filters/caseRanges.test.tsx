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
import { caseRanges, cursorRange, isRange } from "./caseRanges";
import { FilterBar } from "./FilterBar";
import { EMPTY_FILTERS, rowMatchesFilters } from "./filterModel";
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

/** Hourly server buckets over the events, as GET …/timeline-histogram returns them. */
function histogramOf(events: readonly string[]): TimelineHistogramPayload {
  const times = events.map((at) => Date.parse(at));
  const start = Math.floor(Math.min(...times) / HOUR) * HOUR;
  const end = Math.floor(Math.max(...times) / HOUR) * HOUR;
  const buckets: TimelineHistogramPayload["buckets"] = [];
  for (let at = start, index = 0; at <= end; at += HOUR, index += 1) {
    const count = times.filter((t) => t >= at && t < at + HOUR).length;
    buckets.push({
      index,
      start: new Date(at).toISOString(),
      end: new Date(at + HOUR).toISOString(),
      count,
      by_source: count ? { artifacts: count } : {},
    });
  }
  return {
    total_events: events.length,
    parsed_events: events.length,
    unparsed_events: 0,
    bucket_seconds: 3600,
    bucket_count: buckets.length,
    range_start: buckets[0]?.start ?? null,
    range_end: buckets.at(-1)?.end ?? null,
    sources: [{ name: "artifacts", count: events.length }],
    buckets,
  };
}

const rows: GridRow[] = EVENTS.map((timestamp, index) =>
  makeRow(makeRef("timeline", `/events/${index}`), { title: `e${index}`, timestamp }),
);
const selected = (from: string | undefined, to: string | undefined) =>
  rows.filter((row) => rowMatchesFilters(row, { ...EMPTY_FILTERS, from, to }, "Asia/Seoul")).length;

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
    expect(caseRanges(undefined, "utc")).toEqual({ ranges: [], days: [], total: 0 });
  });

  it("cursor ± spans are minute bounds; isRange compares instants", () => {
    const at = Date.parse("2026-10-22T05:10:27Z");
    expect(cursorRange(at, 5 * 60_000)).toEqual({ from: "2026-10-22T05:05Z", to: "2026-10-22T05:15Z" });
    expect(isRange("2026-10-22T05:05:00.000Z", "2026-10-22T05:15Z", cursorRange(at, 5 * 60_000))).toBe(true);
    expect(isRange(undefined, "2026-10-22T05:15Z", cursorRange(at, 5 * 60_000))).toBe(false);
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
    useGridLocalStore.setState({ focusedRow: null });
    installFetch({ "timeline-histogram": () => jsonResponse(histogramOf(EVENTS)) });
  });
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    useGridLocalStore.setState({ focusedRow: null });
    window.location.hash = "";
  });

  const openPanel = async () => {
    renderWithClient(
      <FilterBar filterRef={{ current: null }} query="" onQuery={() => {}} onReturnToGrid={() => {}} />,
    );
    fireEvent.click(screen.getByRole("button", { name: /^조건/ }));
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

  it("커서 ± needs a focused row with a time; then it narrows around that row", async () => {
    const group = await openPanel();
    const cursor = within(group).getByRole("group", { name: "커서 행 기준 범위" });
    expect((within(cursor).getByRole("button", { name: "커서 행 ±5분" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    act(() => useGridLocalStore.setState({ focusedRow: rows[1] ?? null }));
    expect(cursor.textContent).toContain("커서 10-22 14:10:00 ±");
    fireEvent.click(within(cursor).getByRole("button", { name: "커서 행 ±1시간" }));
    expect(useFilterStore.getState().filters).toMatchObject({
      from: "2026-10-22T04:10Z",
      to: "2026-10-22T06:10Z",
    });
    // 05:10 ×5 inside, 06:20 outside.
    const { from, to } = useFilterStore.getState().filters;
    expect(selected(from, to)).toBe(5);
  });
});
