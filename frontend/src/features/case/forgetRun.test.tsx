import { useQuery } from "@tanstack/react-query";
import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { undoDisabledReason } from "../../commands/verdict";
import type { Route } from "../../router";
import { resetAppStore, useAppStore } from "../../state/store";
import { derivedOriginOf, useDerivedStore } from "../derived/store";
import { useGridLocalStore } from "../grid/adapter";
import { artifactsCollection } from "../grid/columns/artifacts";
import { buildViewerTarget } from "../grid/gridCommands";
import { applyReviewAction, resetCaseDbHandles } from "../grid/reviewActions";
import { getSessionNote, noteKey, setSessionNote, useSessionNote } from "../grid/sessionNotes";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import { currentVersion, rememberReviewMarks, resetMarkVersions } from "../review/markVersions";
import { useReviewToolsUi } from "../review/uiStore";
import { NOTHING_TO_UNDO_REASON, recordMark, resetUndoLog, undoLastMark } from "../review/undoLog";
import { fetchSearchPage, resetSearchCursors } from "../search/rows";
import { rememberRoute, stageRoute } from "../stages/stages";
import { getViewerTarget, setViewerTarget } from "../viewer/adapter";
import { importedJob, REIMPORTS, replaceRun } from "../viewer/reimport.testSupport";
import { caseLinkOf, useCaseLinks } from "./caseLink";
import { useReplacedRuns } from "./forgetRun";

const RUN = "run-1";
const row = artifactsCollection.mapRow({ _kind: "browser", _index: 2, details: {} }, 2, {
  ref: { id: "artifacts", kind: "browser" },
});

beforeEach(() => {
  resetAppStore({ runs: [importedJob("first")] });
  resetCaseDbHandles();
  resetMarkVersions();
  resetSearchCursors();
  resetUndoLog();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function mountApp() {
  const query = queryWrapper();
  renderHook(() => useReplacedRuns(), { wrapper: query.wrapper });
  return query;
}

describe.each(REIMPORTS)("after a %s", (change) => {
  it("a verdict goes to the case the run has now", async () => {
    let caseId = "run-before";
    const calls = installFetch({
      "/runs/import": () => jsonResponse(importedJob("first")),
      "/case-db/ensure": () => jsonResponse({ database: "D:/out/rapidtriage-case.db", case_id: caseId }),
      "/review-batch": () => jsonResponse({ marks: [] }),
    });
    const cases = () =>
      calls
        .filter((call) => call.url.includes("/review-batch"))
        .map((call) => (call.body as { case_id: string }).case_id);
    const { wrapper } = mountApp();
    await applyReviewAction(RUN, [row], "relevant");
    caseId = "run-after";
    await replaceRun(change, wrapper);
    await applyReviewAction(RUN, [row], "relevant");
    expect(cases()).toEqual(["run-before", "run-after"]);
  });

  it("a verdict still waiting for the earlier case is not written", async () => {
    let answer: (response: Response) => void = () => {};
    const calls = installFetch({
      "/runs/import": () => jsonResponse(importedJob("first")),
      "/case-db/ensure": () => new Promise<Response>((resolve) => (answer = resolve)),
      "/review-batch": () => jsonResponse({ marks: [] }),
    });
    const { wrapper } = mountApp();
    const refused = expect(applyReviewAction(RUN, [row], "relevant")).rejects.toThrow("다시 판정");
    await waitFor(() => expect(calls).toHaveLength(1));
    await replaceRun(change, wrapper);
    answer(jsonResponse({ database: "D:/out/rapidtriage-case.db", case_id: "run-before" }));
    await refused;
    expect(calls.some((call) => call.url.includes("/review-batch"))).toBe(false);
  });

  it("Z, the expected mark versions and an open note of the earlier result are gone", async () => {
    installFetch({ "/runs/import": () => jsonResponse(importedJob("first")) });
    const { wrapper } = mountApp();
    const target = { target: "artifact:7" };
    rememberReviewMarks(
      RUN,
      [{ target_type: "artifact", target_id: "7", collection: "", kind: "", locator: "", version: 4 }],
      false,
    );
    useReviewToolsUi.getState().openNotePanel({ runId: RUN, row });
    await recordMark({ runId: RUN, rows: [row], action: "relevant", label: "관련 있음" }, async () => ({}));
    expect(undoDisabledReason(RUN)).toBeUndefined();
    await replaceRun(change, wrapper);
    expect(undoDisabledReason(RUN)).toBe(NOTHING_TO_UNDO_REASON);
    expect(useReviewToolsUi.getState().noteTarget).toBeNull();
    expect(currentVersion(RUN, target)).toBeUndefined();
  });

  it("a mark being saved, a Z waiting for it and a mark behind it reach no row of the new result", async () => {
    installFetch({ "/runs/import": () => jsonResponse(importedJob("first")) });
    const { wrapper } = mountApp();
    const mark = { runId: RUN, rows: [row], action: "relevant" as const, label: "관련 있음" };
    let stored = () => {};
    const saving = recordMark(
      mark,
      () =>
        new Promise<object>((resolve) => {
          stored = () => resolve({});
        }),
    );
    const restore = vi.fn(async () => ({ text: "", kept: 0 }));
    const undo = expect(undoLastMark(RUN, restore)).rejects.toThrow("다시 가져와");
    const write = vi.fn(async () => ({}));
    const behind = expect(recordMark(mark, write)).rejects.toThrow("다시 판정");
    await replaceRun(change, wrapper);
    stored();
    await Promise.all([saving, undo, behind]);
    expect([restore.mock.calls.length, write.mock.calls.length]).toEqual([0, 0]);
    expect(undoDisabledReason(RUN)).toBe(NOTHING_TO_UNDO_REASON);
  });

  it("a note of this session is not shown at the record now in its place", async () => {
    installFetch({ "/runs/import": () => jsonResponse(importedJob("first")) });
    const { wrapper } = mountApp();
    const key = noteKey(RUN, row.ref);
    setSessionNote(key, "earlier record");
    setSessionNote(noteKey("run-2", row.ref), "other run");
    const note = renderHook(() => useSessionNote(key));
    expect(note.result.current).toBe("earlier record");
    await replaceRun(change, wrapper);
    expect(note.result.current).toBeUndefined();
    expect(getSessionNote(noteKey("run-2", row.ref))).toBe("other run");
  });

  it("lists, counts and details already read are read again", async () => {
    let state = "before";
    const calls = installFetch({
      "/runs/import": () => jsonResponse(importedJob("first")),
      "/search": () =>
        jsonResponse({ matches: Array.from({ length: 300 }, (_, i) => ({ pointer: `${state}/${i}` })) }),
    });
    const { client, wrapper } = mountApp();
    const keys = [
      ["run-summary", RUN],
      ["registry-values", RUN, "hive", "key"],
      ["collection", RUN, "search", ""],
    ];
    for (const key of [...keys, ["run-tree", "run-2"]]) client.setQueryData(key, "before");
    const tree = renderHook(
      () => useQuery({ queryKey: ["run-tree", RUN], queryFn: () => state, staleTime: 60_000 }),
      { wrapper },
    );
    await waitFor(() => expect(tree.result.current.data).toBe("before"));
    const search = { keywords: ["a"], combine: "any", mode: "fuzzy" } as const;
    const page = (offset: number) =>
      fetchSearchPage(RUN, { search: { ...search, keywords: ["a"] }, offset, limit: 100 });
    await page(0);
    state = "after";
    await replaceRun(change, wrapper);
    await waitFor(() => expect(tree.result.current.data).toBe("after"));
    for (const key of keys) expect(client.getQueryData(key)).toBeUndefined();
    expect(client.getQueryData(["run-tree", "run-2"])).toBe("before");
    expect((await page(100)).rows[0]).toEqual({ pointer: "after/100" });
    expect(calls.filter((call) => call.url.includes("/search?"))).toHaveLength(2);
  });

  it("no row stays selected or open, and no stage returns to one", async () => {
    installFetch({ "/runs/import": () => jsonResponse(importedJob("first")) });
    const { wrapper } = mountApp();
    const target = buildViewerTarget(RUN, row);
    const route: Route = { runId: RUN, collection: "artifacts", kind: "browser", row: row.ref };
    useAppStore.setState({ route, viewerTarget: target, viewerRow: row, selectedRowKeys: [row.rowKey] });
    useGridLocalStore.getState().setRoute({ runId: RUN });
    useGridLocalStore.getState().select([row.rowKey]);
    useGridLocalStore.getState().publishFocusedRow(row, target);
    setViewerTarget(target, row);
    rememberRoute(route);
    useCaseLinks.getState().setLink(RUN, null);
    useDerivedStore.getState().rememberOrigin(RUN, row.ref, { table: "paths", normalized: "a" });
    await replaceRun(change, wrapper);
    expect(useAppStore.getState()).toMatchObject({
      viewerTarget: null,
      viewerRow: null,
      selectedRowKeys: [],
    });
    expect(useAppStore.getState().route.row).toBeUndefined();
    const grid = useGridLocalStore.getState();
    expect([grid.selectedKeys.size, grid.focusedRow, grid.target]).toEqual([0, null, null]);
    expect(getViewerTarget()).toBeNull();
    expect(stageRoute("explore", { runId: RUN, collection: "intake" })?.row).toBeUndefined();
    expect(caseLinkOf(RUN)).toBeUndefined();
    expect(derivedOriginOf(RUN, row.ref)).toBeUndefined();
  });
});
