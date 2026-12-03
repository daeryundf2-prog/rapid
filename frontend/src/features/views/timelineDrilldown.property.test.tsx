import { fireEvent, render } from "@testing-library/react";
import * as fc from "fast-check";
import { expect, it, vi } from "vitest";
import { ANNOUNCE_DEBOUNCE_MS, getAnnouncerSnapshot, resetAnnouncer } from "../../a11y/announcer";
import { resetAppStore } from "../../state/store";
import { applyClientFilters } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { useGridLocalStore } from "../grid/adapter";
import { makeRef, makeRow } from "../grid/columns/common";
import { queryWrapper } from "../grid/testSupport";
import { HistogramView } from "./HistogramView";
import type { TimelineHistogramPayload } from "./histogram";

const hour = 3_600_000;
const start = Date.UTC(2024, 0, 1);
const iso = (ms: number) => new Date(ms).toISOString();
const key = fc.constantFrom("Home", "End", "ArrowLeft", "ArrowRight", "Enter", "Escape");

function checkDrilldown(counts: number[], actions: { key: string; shift: boolean }[]) {
  const events = counts.flatMap((count, index) =>
    Array.from({ length: count }, (_, j) => ({
      index,
      time: start + index * hour + (j % 2 === 0 ? 0 : hour - 1),
      id: `${index}-${j}`,
    })),
  );
  const rows = events.map(({ id, time }) =>
    makeRow(makeRef("timeline", id), { title: id, timestamp: iso(time) }),
  );
  const payload: TimelineHistogramPayload = {
    parsed_events: events.length,
    total_events: events.length,
    unparsed_events: 0,
    sources: [],
    bucket_count: counts.length,
    bucket_seconds: 3600,
    range_start: iso(start),
    range_end: iso(start + counts.length * hour),
    buckets: counts.map((count, index) => ({
      index,
      count,
      start: iso(start + index * hour),
      end: iso(start + (index + 1) * hour),
    })),
  };
  resetAppStore({ route: { runId: "synthetic", collection: "timeline", tz: "utc" } });
  useGridLocalStore.getState().setRoute({ runId: "synthetic", collection: { id: "timeline" } });
  resetAnnouncer();
  const { client, wrapper } = queryWrapper();
  client.setQueryData(["timeline-histogram", "synthetic"], payload);
  const view = render(<HistogramView />, { wrapper });
  try {
    const bars = Array.from(view.container.querySelectorAll<HTMLButtonElement>("button[data-bar-index]"));
    expect(bars).toHaveLength(counts.length);
    let cursor = 0;
    let anchor: number | null = null;
    let spoken = "";
    let bounds: { from?: string; to?: string } = {};
    for (const step of actions) {
      const bar = bars[cursor];
      if (!bar) throw new Error("Expected a visible timeline bar");
      fireEvent.keyDown(bar, { key: step.key, shiftKey: step.shift });
      if (step.key === "Enter") {
        const low = Math.min(anchor ?? cursor, cursor);
        const high = Math.max(anchor ?? cursor, cursor);
        const expected = events.filter((event) => low <= event.index && event.index <= high);
        bounds = { from: iso(start + low * hour), to: iso(start + (high + 1) * hour - 1) };
        const matching = applyClientFilters(rows, useFilterStore.getState().filters, "utc");
        expect(matching.map((row) => row.ref.locator)).toEqual(expected.map((event) => event.id));
        spoken = `시간 범위 필터를 적용했습니다: ${expected.length}건`;
      } else if (step.key === "Escape") {
        anchor = null;
      } else {
        anchor = step.shift ? (anchor ?? cursor) : null;
        if (step.key === "Home") cursor = 0;
        else if (step.key === "End") cursor = bars.length - 1;
        else cursor = Math.min(bars.length - 1, Math.max(0, cursor + (step.key === "ArrowLeft" ? -1 : 1)));
      }
      expect(bars.map((button) => button.getAttribute("aria-pressed") === "true")).toEqual(
        bars.map(
          (_, index) =>
            anchor !== null && index >= Math.min(anchor, cursor) && index <= Math.max(anchor, cursor),
        ),
      );
      expect(bars.filter((button) => button.tabIndex === 0)).toEqual([bars[cursor]]);
      const { from, to } = useFilterStore.getState().filters;
      expect([from, to]).toEqual([bounds.from, bounds.to]);
      vi.advanceTimersByTime(ANNOUNCE_DEBOUNCE_MS.polite);
      expect(getAnnouncerSnapshot().polite.trim()).toBe(spoken);
    }
  } finally {
    view.unmount();
    client.clear();
    resetAnnouncer();
  }
}

it("drills down to the synthetic event IDs and count covered by the selected bars", () => {
  vi.useFakeTimers();
  try {
    const counts = fc
      .tuple(
        fc.integer({ min: 1, max: 3 }),
        fc.array(fc.integer({ min: 0, max: 4 }), { maxLength: 5 }),
        fc.integer({ min: 1, max: 3 }),
      )
      .map(([first, middle, last]) => [first, ...middle, last]);
    fc.assert(
      fc.property(
        counts,
        fc.array(fc.record({ key, shift: fc.boolean() }), { minLength: 1, maxLength: 20 }),
        checkDrilldown,
      ),
      {
        seed: 234,
        numRuns: 35,
        examples: [
          [
            [2, 0, 3],
            [
              { key: "End", shift: false },
              { key: "Home", shift: true },
              { key: "Enter", shift: false },
            ],
          ],
        ],
      },
    );
  } finally {
    vi.useRealTimers();
  }
});
