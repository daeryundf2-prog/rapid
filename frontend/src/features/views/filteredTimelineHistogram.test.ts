import { afterEach, expect, it, vi } from "vitest";
import { EMPTY_FILTERS } from "../filters/filterModel";
import { filteredTimelineHistogram } from "./filteredTimelineHistogram";
import type { TimelineHistogramPayload } from "./histogram";

afterEach(() => {
  vi.unstubAllGlobals();
});
const layout = {
  buckets: [{ index: 0, start: "2026-01-01T00:00:00Z" }],
  bucket_seconds: 86400,
} as TimelineHistogramPayload;
it("counts server matches for merged file events without testing the representative type again", async () => {
  const fetcher = vi.fn(async (_url: string) =>
    Response.json({
      events: [
        { timestamp: "2026-01-01T00:00:00Z", event_type: "file-created", labels: ["created", "modified"] },
      ],
      matched: 1,
      applied_filters: {},
      histogram_rows: [{ time: 1767225600 }],
    }),
  );
  vi.stubGlobal("fetch", fetcher);
  const result = await filteredTimelineHistogram(
    "fake",
    layout,
    undefined,
    { filters: { ...EMPTY_FILTERS, types: ["file-modified"] }, text: "2026-01-01", timezone: "utc" },
    new AbortController().signal,
  );
  expect(fetcher.mock.calls[0]?.[0]).toContain("event_type=file-modified");
  expect(fetcher.mock.calls[0]?.[0]).toContain("q=2026-01-01");
  expect(result.matched_events).toBe(1);
});
it("withholds a note count when marks are incomplete", async () => {
  vi.stubGlobal("fetch", async () => Response.json({ marks: [], truncated: true }));
  await expect(
    filteredTimelineHistogram(
      "fake",
      layout,
      undefined,
      { filters: { ...EMPTY_FILTERS, notes: true }, text: "", timezone: "utc" },
      new AbortController().signal,
    ),
  ).rejects.toThrow("검토 목록");
});
