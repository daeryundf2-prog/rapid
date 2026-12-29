import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { resetAppStore, useAppStore } from "../../state/store";
import { dayBounds } from "../../utils/time";
import { RECENT_RANGES_KEY, recentRanges, SAVED_CONDITIONS_KEY, savedConditions } from "./conditionMemory";
import { FilterDateTime } from "./FilterDateTime";
import { applyFiltersToQuery, timeRangeText } from "./filterModel";
import { useFilterStore } from "./filterStore";

const DAY = "2026-12-29";
const SEOUL_DAY = { from: "2026-12-28T15:00Z", to: "2026-12-29T14:59Z" };

beforeEach(() => {
  localStorage.clear();
  resetAppStore();
});
afterEach(cleanup);

describe("a date is the day of the zone on the screen", () => {
  it("covers midnight to midnight there, also on a day that is not 24 hours long", () => {
    expect(dayBounds(DAY, "Asia/Seoul")).toEqual(SEOUL_DAY);
    expect(dayBounds("2025-11-02", "America/New_York")).toEqual({
      from: "2025-11-02T04:00Z",
      to: "2025-11-03T04:59Z",
    });
    expect(dayBounds("2026-12-29T00:00Z", "Asia/Seoul")).toBeNull();
    expect(dayBounds("2026-02-30", "Asia/Seoul")).toBeNull();
  });

  it("from the address, for the list, the request and the chip", () => {
    useAppStore
      .getState()
      .patchRoute({ runId: "r", collection: "files", tz: "Asia/Seoul", from: DAY, to: DAY });
    const { filters } = useFilterStore.getState();
    expect(filters).toMatchObject(SEOUL_DAY);
    const sent = applyFiltersToQuery(
      { ref: { id: "files" }, offset: 0, limit: 1 },
      filters,
      [],
      "Asia/Seoul",
    );
    expect(sent.rowConditions).toMatchObject({ from: "2026-12-28T15:00:00.000Z", to: SEOUL_DAY.to });
    expect(timeRangeText(filters.from, filters.to, "Asia/Seoul")).toBe("2026-12-29 00:00 ~ 23:59 KST");
  });

  it("waits for the run that names the evidence zone", () => {
    useAppStore.getState().patchRoute({ runId: "r", collection: "files", from: DAY, to: DAY });
    expect(useAppStore.getState().route.from).toBe(DAY);
    const run = { run_id: "r", evidence_timezone: "Asia/Seoul" };
    useAppStore.setState({ runs: [run] as never });
    expect(useAppStore.getState().route).toMatchObject(SEOUL_DAY);
  });

  it("typed into a bound, once the field is left", () => {
    const seen: (string | undefined)[] = [];
    const field = (end: boolean) => (
      <FilterDateTime label="시각" timezone="Asia/Seoul" end={end} onChange={(bound) => seen.push(bound)} />
    );
    const { rerender } = render(field(false));
    fireEvent.change(screen.getByLabelText("시각"), { target: { value: DAY } });
    expect(seen).toEqual([]);
    fireEvent.blur(screen.getByLabelText("시각"));
    rerender(field(true));
    fireEvent.change(screen.getByLabelText("시각"), { target: { value: DAY } });
    fireEvent.keyDown(screen.getByLabelText("시각"), { key: "Enter" });
    expect(seen).toEqual([SEOUL_DAY.from, SEOUL_DAY.to]);
  });

  it("but a date stored by an earlier version stays the UTC day it was", () => {
    const utcDay = { from: `${DAY}T00:00Z`, to: `${DAY}T23:59Z` };
    localStorage.setItem(RECENT_RANGES_KEY, JSON.stringify([{ from: DAY, to: DAY }]));
    localStorage.setItem(
      SAVED_CONDITIONS_KEY,
      JSON.stringify([{ name: "a", filters: { from: DAY, to: DAY } }]),
    );
    expect(recentRanges()).toEqual([utcDay]);
    expect(savedConditions()[0]?.filters).toMatchObject(utcDay);
  });
});
