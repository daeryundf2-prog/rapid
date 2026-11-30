// biome-ignore-all lint/a11y: the strip is an ARIA widget driven through its buttons
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAppStore } from "../../state/store";
import { useFilterStore } from "../filters/filterStore";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import { TimelineStrip } from "./TimelineStrip";
import type { TimelineHistogramPayload } from "./histogram";

function payload(buckets: Array<[string, number]>, bucketSeconds: number): TimelineHistogramPayload {
  return {
    total_events: buckets.reduce((sum, [, count]) => sum + count, 0),
    parsed_events: buckets.reduce((sum, [, count]) => sum + count, 0),
    unparsed_events: 0,
    bucket_seconds: bucketSeconds,
    bucket_count: buckets.length,
    range_start: buckets[0]?.[0] ?? null,
    range_end: null,
    sources: [],
    buckets: buckets.map(([start, count], index) => ({
      index,
      start,
      end: new Date(Date.parse(start) + bucketSeconds * 1000).toISOString(),
      count,
    })),
  };
}

const THREE_HOURS = payload(
  [
    ["2026-10-01T10:00:00Z", 3],
    ["2026-10-01T11:00:00Z", 5],
    ["2026-10-01T12:00:00Z", 2],
  ],
  3600,
);

function renderStrip() {
  const { wrapper } = queryWrapper();
  return render(<TimelineStrip runId="r1" />, { wrapper });
}

async function bars(): Promise<HTMLElement[]> {
  const group = await screen.findByRole("group", { name: /시간 막대/ });
  return Array.from(group.querySelectorAll<HTMLElement>("button"));
}

beforeEach(() => {
  resetAppStore();
  useFilterStore.getState().patchFilters({ from: undefined, to: undefined });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("TimelineStrip", () => {
  it("closes a keyboard range with two activations instead of selecting one bar twice", async () => {
    installFetch({ "/timeline-histogram": () => jsonResponse(THREE_HOURS) });
    renderStrip();
    const cols = await bars();
    expect(cols).toHaveLength(3);

    // First activation anchors; nothing is applied yet.
    fireEvent.click(cols[0] as HTMLElement);
    expect(useFilterStore.getState().filters.from).toBeUndefined();
    expect(cols[0]?.getAttribute("data-anchor")).toBe("");

    // The second activation closes the range over both ends.
    fireEvent.click(cols[2] as HTMLElement);
    await waitFor(() => expect(useFilterStore.getState().filters.from).toBe("2026-10-01T10:00:00.000Z"));
    expect(useFilterStore.getState().filters.to).toBe("2026-10-01T12:59:59.999Z");
    expect(cols[0]?.getAttribute("data-anchor")).toBeNull();
  });

  it("says the histogram failed instead of rendering nothing", async () => {
    installFetch({ "/timeline-histogram": () => jsonResponse({ detail: "boom" }, 500) });
    renderStrip();
    expect(await screen.findByText(/시간 개요를 불러오지 못했습니다/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "다시 시도" })).toBeTruthy();
  });
});
