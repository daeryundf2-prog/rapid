import { cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { resetAppStore, useAppStore } from "../../state/store";
import { serverConditionParams } from "../filters/rowConditions";
import { useGridLocalStore } from "../grid/adapter";
import { installFetch, jsonResponse, renderWithClient, resetGridStore } from "../grid/testSupport";
import { HistogramView } from "./HistogramView";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("uses the grid's precise date-only window for aggregation and the clicked row", async () => {
  resetAppStore();
  resetGridStore();
  const from = "2025-03-09T06:59:59.123400Z";
  const to = "2025-03-09T06:59:59.123456Z";
  useGridLocalStore.getState().setRoute({ collection: { id: "timeline" } });
  useAppStore.getState().patchRoute({ runId: "run-1", collection: "timeline", view: "histogram", from, to });
  const calls = installFetch({
    "/timeline-histogram": (url) => {
      const scoped = url.searchParams.get("from") === from && url.searchParams.get("to") === to;
      const count = scoped ? 1 : 2;
      return jsonResponse({
        total_events: 2,
        matched_events: count,
        parsed_events: count,
        bucket_seconds: 300,
        plot_start: scoped ? from : "1980-01-01T00:00:00Z",
        plot_end: scoped ? "2025-03-09T06:59:59.123457Z" : "2100-01-01T00:00:00Z",
        buckets: [{ index: 0, start: "2025-03-09T06:55:00Z", end: "2025-03-09T07:00:00Z", count }],
      });
    },
  });
  renderWithClient(<HistogramView />);
  const bar = await screen.findByRole("button", { name: /건$/ });
  const params = new URL(calls[0]?.url ?? "", "http://localhost").searchParams;
  expect(Object.fromEntries(params)).toEqual({ from, to });
  expect(bar.getAttribute("aria-label")).toMatch(/1건$/);
  fireEvent.click(bar);
  const route = useAppStore.getState().route;
  expect(route.view).toBeUndefined();
  expect(serverConditionParams(route, "UTC", { time: true, geo: false, timeline: true })).toEqual({
    from,
    to,
  });
});

it("orders bounds within the same millisecond and retains the precision written at an offset", () => {
  const params = serverConditionParams(
    { from: "2025-03-09T07:59:59.123456+01:00", to: "2025-03-09T06:59:59.123000Z" },
    "UTC",
    { time: true, geo: false, timeline: true },
  );
  expect(params).toEqual({ from: "2025-03-09T06:59:59.123000Z", to: "2025-03-09T06:59:59.123456Z" });
  expect(
    serverConditionParams({ to: params.from as string }, "UTC", { time: true, geo: false, timeline: true })
      .to,
  ).toBe("2025-03-09T06:59:59.123000Z");
});
