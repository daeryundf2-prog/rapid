import { QueryClient } from "@tanstack/react-query";
import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { makeRow } from "../grid/columns/common";
import { resetCaseDbHandles } from "../grid/reviewActions";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { installPopoutHost } from "./popout/host";
import { useRowVerdicts } from "./useRowVerdicts";
import { viewerActions } from "./viewerActions";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("a mark made or taken back in the viewer's menu refreshes the lists of its run", async () => {
  resetCaseDbHandles();
  installFetch({
    "/case-db/ensure": () => jsonResponse({ database: "/d.db", case_id: "c" }),
    "/case-db/review-batch": () => jsonResponse({ updated_count: 1, targets: [], marks: [] }),
  });
  const client = new QueryClient();
  const uninstall = installPopoutHost(client);
  const list = ["collection", "r1", "files"];
  const other = ["collection", "r2", "files"];
  const row = {
    ...makeRow(
      { collection: "files", locator: "/candidates/1" },
      { title: "a.txt", sourcePath: "C:/a.txt" },
      {},
    ),
    reviewStatus: "relevant" as const,
  };
  const target = { runId: "r1", ref: row.ref, sourcePath: "C:/a.txt" };
  const verdicts = renderHook(() => useRowVerdicts(target, row, "k"));
  for (const change of [
    () =>
      viewerActions({
        target,
        row,
        highlight: undefined,
        partial: false,
        ensureSha256: async () => null,
        onMarked: () => {},
      }).mark("include-in-report"),
    () => verdicts.result.current.unmark("relevant"),
  ]) {
    client.setQueryData(list, []);
    client.setQueryData(other, []);
    await act(async () => {
      await change();
    });
    expect(client.getQueryState(list)?.isInvalidated).toBe(true);
    expect(client.getQueryState(other)?.isInvalidated).toBe(false);
  }
  uninstall();
});
