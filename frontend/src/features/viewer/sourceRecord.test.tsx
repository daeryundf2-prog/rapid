import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RunWithProgress } from "../../api/runsProgress";
import type { GridRow } from "../../contracts/collection";
import { resetAppStore, useAppStore } from "../../state/store";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { cachedSourceRow, resetSourceRecordCache, useSourceRecord } from "./sourceRecord";

const event: GridRow = {
  rowKey: "timeline:/events/0",
  ref: { collection: "timeline", locator: "/events/0" },
  title: "Artifact event: browser-history",
  sourcePath: "C:/Users/alice/History",
  timestamp: "2026-10-17T23:02:48+00:00",
  artifactType: "artifact-browser-history-last-visited",
  provider: "artifacts",
  sha256: null,
  reviewStatus: null,
  tags: [],
  fields: { sourceRecord: { output: "artifacts_browser", row_index: 2 } },
};

const job = (hash: string) =>
  ({
    run_id: "run-1",
    status: "completed",
    origin: "imported",
    transition_log_profile: { head_hash: hash },
  }) as unknown as RunWithProgress;

beforeEach(() => {
  resetSourceRecordCache();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("timeline event source record", () => {
  it("loads the replacement record after a re-import puts another artifact at the same row index", async () => {
    resetAppStore({ runs: [job("first")] });
    let title = "old";
    const calls = installFetch({
      "/artifacts": () =>
        jsonResponse({
          artifacts: {
            browser: { artifacts: [{ record_index: 2, artifact_type: "browser-history", details: { title } }] },
          },
        }),
    });
    const first = renderHook(() => useSourceRecord(event, "run-1"));
    await waitFor(() => expect(first.result.current?.row?.fields.details).toMatchObject({ title: "old" }));
    first.unmount();

    title = "new";
    act(() => useAppStore.getState().setRuns([job("second")]));
    const second = renderHook(() => useSourceRecord(event, "run-1"));
    await waitFor(() => expect(second.result.current?.row?.fields.details).toMatchObject({ title: "new" }));
    expect(cachedSourceRow(event, "run-1")?.fields.details).toMatchObject({ title: "new" });

    // WHY: a same-digest re-import must clear the cached source record, so the open event loads it again.
    title = "newer";
    act(() => resetSourceRecordCache("run-1"));
    await waitFor(() => expect(second.result.current?.row?.fields.details).toMatchObject({ title: "newer" }));
    expect(calls).toHaveLength(3);
  });
});
