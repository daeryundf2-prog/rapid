import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NOTHING_TO_UNDO_REASON, undoDisabledReason, useVerdictUndo } from "../../commands/verdict";
import { resetAppStore } from "../../state/store";
import { artifactsCollection } from "../grid/columns/artifacts";
import { applyReviewAction, resetCaseDbHandles } from "../grid/reviewActions";
import { getSessionNote, noteKey, setSessionNote, useSessionNote } from "../grid/sessionNotes";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import { currentVersion, rememberReviewMarks, resetMarkVersions } from "../review/markVersions";
import { useReviewToolsUi } from "../review/uiStore";
import { importedJob, REIMPORTS, replaceRun } from "../viewer/reimport.testSupport";
import { useReplacedRuns } from "./forgetRun";

const RUN = "run-1";
const row = artifactsCollection.mapRow({ _kind: "browser", _index: 2, details: {} }, 2, {
  ref: { id: "artifacts", kind: "browser" },
});

beforeEach(() => {
  resetAppStore({ runs: [importedJob("first")] });
  resetCaseDbHandles();
  resetMarkVersions();
  useVerdictUndo.getState().clear();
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
    useVerdictUndo
      .getState()
      .push({ runId: RUN, action: "relevant", label: "관련 있음", before: [row], focusKey: null });
    expect(undoDisabledReason(RUN)).toBeUndefined();
    await replaceRun(change, wrapper);
    expect(undoDisabledReason(RUN)).toBe(NOTHING_TO_UNDO_REASON);
    expect(useReviewToolsUi.getState().noteTarget).toBeNull();
    expect(currentVersion(RUN, target)).toBeUndefined();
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
});
