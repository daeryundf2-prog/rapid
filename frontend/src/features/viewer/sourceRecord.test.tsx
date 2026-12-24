import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetArtifactCountsCache } from "../../api/collections";
import { resetAppStore, useAppStore } from "../../state/store";
import { ImportDialog } from "../case/ImportDialog";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import { useCollectionQuery } from "../grid/useCollectionQuery";
import { resetViewerAdapter } from "./adapter";
import { cachedSourceRow, useSourceRecord } from "./sourceRecord";

beforeEach(() => {
  resetAppStore();
  resetViewerAdapter();
  resetArtifactCountsCache();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const job = (hash: string) => ({
  run_id: "run-1",
  status: "completed",
  origin: "imported",
  transition_log_profile: { head_hash: hash },
});

it.each(["same-hash import", "changed-hash poll"])(
  "an open event names the replaced source record after a %s",
  async (change) => {
    resetAppStore({ runs: [job("first")] });
    let title = "before";
    installFetch({
      "/runs/import": () => jsonResponse(job("first")),
      "/timeline": () =>
        jsonResponse({
          events: [
            {
              timestamp: "2026-01-01T00:00:00Z",
              event_type: `visit-${title}`,
              details: { source_record: { output: "artifacts_browser", row_index: 2 } },
            },
          ],
          pagination: { total: 1 },
        }),
      "/artifacts": () =>
        jsonResponse({
          artifacts: { browser: { artifacts: [{ record_index: 2, details: { title } }], total: 3 } },
        }),
    });
    const { wrapper } = queryWrapper();
    const view = renderHook(
      () => {
        const list = useCollectionQuery(
          { ref: { id: "timeline" }, offset: 0, limit: 50 },
          { runId: "run-1" },
        );
        const event = list.loadedRows[0] ?? null;
        return { event, source: useSourceRecord(event, "run-1") };
      },
      { wrapper },
    );
    const shown = () => view.result.current.source?.row?.fields.details;
    await waitFor(() => expect(shown()).toEqual({ title: "before" }));

    title = "after";
    if (change === "same-hash import") {
      render(<ImportDialog onClose={() => {}} />, { wrapper });
      fireEvent.change(screen.getByLabelText("완료된 처리 작업의 출력 폴더"), {
        target: { value: "/synthetic/run" },
      });
      fireEvent.click(screen.getByRole("button", { name: "불러오기" }));
    } else {
      act(() => useAppStore.getState().setRuns([job("second")]));
    }
    await waitFor(() => expect(shown()).toEqual({ title: "after" }));
    const { event } = view.result.current;
    expect(JSON.stringify(event)).toContain("visit-after");
    expect(cachedSourceRow(event, "run-1")?.fields.details).toEqual({ title: "after" });
  },
);
