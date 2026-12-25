import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetArtifactCountsCache } from "../../api/collections";
import { resetAppStore } from "../../state/store";
import { timelineCollection } from "../grid/columns/timeline";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import { PivotStrip } from "./PivotStrip";
import { resetPivotCounts } from "./pivotCounts";
import { importedJob, REIMPORTS, replaceRun } from "./reimport.testSupport";

beforeEach(() => {
  resetAppStore({ runs: [importedJob("first")] });
  resetArtifactCountsCache();
  resetPivotCounts();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it.each(REIMPORTS)("counts the related rows again after a %s", async (change) => {
  let matched = 3;
  const event = { path: "/synthetic/a.log", timestamp: "2026-01-01T00:00:00Z", event_type: "visit" };
  installFetch({
    "/runs/import": () => jsonResponse(importedJob("first")),
    "/timeline": (url) =>
      jsonResponse({
        events: url.searchParams.has("from") ? [] : Array(matched).fill(event),
        pagination: { matched, has_more: false },
      }),
  });
  const row = timelineCollection.mapRow(event, 0, { ref: { id: "timeline" } });
  const { wrapper } = queryWrapper();
  const strip = render(<PivotStrip row={row} runId="run-1" />);
  const counts = () => screen.getByTestId("viewer-pivots").textContent?.match(/\d+건/g);
  await waitFor(() => expect(counts()).toEqual(["3건", "3건"]));
  strip.unmount();
  matched = 8;
  await replaceRun(change, wrapper);
  render(<PivotStrip row={row} runId="run-1" />);
  await waitFor(() => expect(counts()).toEqual(["8건", "8건"]));
});
