import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ensureCaseDb } from "../../api/caseDb";
import { followOutputsId, forgetOutputsId, outputsIdField } from "../../api/outputsId";
import { postTagBatch } from "../../api/reviewTools";
import type { CollectionQuery } from "../../contracts/collection";
import { resetAppStore, useAppStore } from "../../state/store";
import { markRows } from "../actions/actionApi";
import { COLLECTIONS } from "../grid/columns";
import { applyReviewAction, resetCaseDbHandles } from "../grid/reviewActions";
import { OUTPUTS_CHANGED_NOTICE, reviewMapKey, useReviewInvalidation } from "../grid/reviewMap";
import { filesHandler, installFetch, jsonResponse, queryWrapper, resetGridStore } from "../grid/testSupport";
import { PAGE_SIZE, useCollectionQuery } from "../grid/useCollectionQuery";
import { resetMarkVersions } from "../review/markVersions";
import { useReviewConflict } from "../review/reviewConflict";
import { importedJob, REIMPORTS, replaceRun } from "../viewer/reimport.testSupport";
import { useReplacedRuns } from "./forgetRun";

const RUN = "run-1";
const REFUSED =
  "이 화면을 연 뒤 처리 결과 파일이 바뀌어, 화면의 행과 저장될 행이 같은 증거인지 확인할 수 없습니다. 판정을 저장하지 않았습니다. 화면을 새로 고친 뒤 다시 판정하세요.";
const row = COLLECTIONS.files.mapRow({ path: "C:/e/a.txt" }, 1, { ref: { id: "files" } });
const handle = { database: "D:/out/rapidtriage-case.db", case_id: "run-1" };
const files: CollectionQuery = { ref: { id: "files" }, offset: 0, limit: PAGE_SIZE };

beforeEach(() => {
  resetAppStore({ runs: [importedJob("first")] });
  resetGridStore();
  resetCaseDbHandles();
  resetMarkVersions();
  forgetOutputsId(RUN);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function openFiles() {
  const query = queryWrapper();
  renderHook(
    () => {
      useReplacedRuns();
      useReviewInvalidation();
    },
    { wrapper: query.wrapper },
  );
  const list = renderHook(() => useCollectionQuery(files, { runId: RUN }), { wrapper: query.wrapper });
  return { ...query, rows: () => list.result.current.loadedRows };
}

type Calls = ReturnType<typeof installFetch>;
const sentTo = (calls: Calls, path: string) =>
  calls.filter((call) => call.url.includes(path)).map((call) => call.body as Record<string, unknown>);

describe("the result files a verdict was given on", () => {
  it("every verdict names the files the list was read from, also after a later list names others", async () => {
    let id = "files-a";
    const calls = installFetch({
      "/files": filesHandler(3),
      "/review-map": () => jsonResponse({ marks: [], outputs_id: id, outputs_confirmed: true }),
      "/case-db/ensure": () => jsonResponse({ ...handle, outputs_id: id }),
      "/review-batch": () => jsonResponse({ marks: [] }),
      "/actions/mark": () => jsonResponse({}),
    });
    const { client, rows } = openFiles();
    await waitFor(() => expect(rows()).toHaveLength(3));
    await waitFor(() => expect(outputsIdField(RUN)).toEqual({ outputs_id: "files-a" }));
    id = "files-b";
    await client.invalidateQueries({ queryKey: reviewMapKey(RUN) });
    expect(useAppStore.getState().notice?.text).toBe(OUTPUTS_CHANGED_NOTICE);

    await applyReviewAction(RUN, [row], "relevant");
    await postTagBatch(handle, RUN, [], { tag_ids: [1] });
    await markRows(RUN, { selection: { rows: [] }, mark: {}, dry_run: false, actor: { kind: "human" } });
    const sent = [...sentTo(calls, "/review-batch"), ...sentTo(calls, "/actions/mark")];
    expect(sent.map((body) => body.outputs_id)).toEqual(["files-a", "files-a", "files-a"]);
  });

  it("a server that names no files gets the request it always got", async () => {
    const calls = installFetch({
      "/case-db/ensure": () => jsonResponse(handle),
      "/review-batch": () => jsonResponse({ marks: [] }),
    });
    await applyReviewAction(RUN, [row], "relevant");
    expect(sentTo(calls, "/review-batch")[0]).not.toHaveProperty("outputs_id");
  });

  it("a refusal because the files changed is shown as it is, without a conflict prompt or a second try", async () => {
    const calls = installFetch({
      "/case-db/ensure": () => jsonResponse({ ...handle, outputs_id: "files-a" }),
      "/review-batch": () => jsonResponse({ detail: REFUSED }, 409),
    });
    await expect(applyReviewAction(RUN, [row], "relevant")).rejects.toThrow(REFUSED);
    expect(sentTo(calls, "/review-batch")).toHaveLength(1);
    expect(useReviewConflict.getState().prompt).toBeNull();
  });

  it("rows read before the first name of the files are read again once", async () => {
    let reads = 0;
    const page = filesHandler(3);
    installFetch({
      "/files": (...args) => {
        reads += 1;
        return page(...args);
      },
      "/case-db/ensure": () => jsonResponse({ ...handle, outputs_id: "files-a" }),
    });
    const { rows } = openFiles();
    await waitFor(() => expect(rows()).toHaveLength(3));
    const before = reads;
    await new Promise((resolve) => setTimeout(resolve, 2));
    await ensureCaseDb(RUN);
    await waitFor(() => expect(reads).toBe(before * 2));
    await ensureCaseDb(RUN);
    expect(reads).toBe(before * 2);
  });

  it("a case that may hold other files is settled when the run is opened, and verdicts without a row are named", async () => {
    let confirmed = false;
    const calls = installFetch({
      "/files": filesHandler(3),
      "/review-map": () => jsonResponse({ marks: [], outputs_id: "files-a", outputs_confirmed: confirmed }),
      "/case-db/ensure": () => {
        confirmed = true;
        return jsonResponse({
          ...handle,
          outputs_id: "files-a",
          import_result: { review_marks: { linked: 1, not_linked: [{}, {}] } },
        });
      },
    });
    openFiles();
    await waitFor(() => expect(sentTo(calls, "/review-map")).toHaveLength(2));
    expect(sentTo(calls, "/case-db/ensure")).toHaveLength(1);
    expect(useAppStore.getState().notice?.text).toContain("판정 2건을 새 행에 잇지 못했습니다");
  });

  it.each(REIMPORTS)("after a %s the new files are named", async (change) => {
    installFetch({ "/runs/import": () => jsonResponse(importedJob("first")) });
    const { wrapper } = openFiles();
    followOutputsId(RUN, { outputs_id: "files-a" });
    await replaceRun(change, wrapper);
    expect(outputsIdField(RUN)).toEqual({});
  });
});
