import { act, cleanup, fireEvent, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ReviewMapMark } from "../../api/caseDb";
import type { CollectionQuery } from "../../contracts/collection";
import { useAppStore } from "../../state/store";
import {
  betweenReviewWrites,
  currentVersion,
  rememberReviewMarks,
  trackReviewWrite,
} from "../review/markVersions";
import { COLLECTIONS } from "./columns";
import { DataGrid } from "./DataGrid";
import { applyNote, reviewLocatorTarget, reviewTargetOf } from "./reviewActions";
import {
  buildReviewMap,
  invalidateReviewQueries,
  overlayReview,
  rowReviewKey,
  useReviewMap,
} from "./reviewMap";
import {
  filesHandler,
  installFetch,
  jsonResponse,
  queryWrapper,
  renderWithClient,
  resetGridStore,
} from "./testSupport";
import { PAGE_SIZE, useCollectionQuery } from "./useCollectionQuery";

const mark = (extra: Partial<ReviewMapMark>): ReviewMapMark => ({
  citation_id: "R-1",
  target_type: "file_record",
  target_id: "12",
  status: "relevant",
  tags: [],
  note: "",
  include_in_report: false,
  updated_at: "2026-10-11T00:00:00Z",
  collection: "files",
  kind: "",
  locator: "/candidates/1",
  ...extra,
});

beforeEach(() => resetGridStore());
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("review map overlay", () => {
  it("matches grid rows and search hits by collection | kind | locator", () => {
    const map = buildReviewMap([
      mark({ tags: ["북마크"], note: "확인" }),
      mark({ collection: "artifacts", kind: "eventlog", locator: "/artifacts/7", status: "excluded" }),
    ]);
    const file = COLLECTIONS.files.mapRow({ path: "C:/e/a.txt" }, 1, { ref: { id: "files" } });
    const other = COLLECTIONS.files.mapRow({ path: "C:/e/b.txt" }, 2, { ref: { id: "files" } });
    const artifact = COLLECTIONS.artifacts.mapRow({ _kind: "eventlog", _index: 7 }, 0, {
      ref: { id: "artifacts" },
    });
    const hit = COLLECTIONS.search.mapRow({ source: "files", pointer: "/candidates/1" }, 0, {
      ref: { id: "search" },
    });
    expect(rowReviewKey(file)).toBe("files||/candidates/1");
    expect(overlayReview(file, map)).toMatchObject({ reviewStatus: "relevant", tags: ["북마크"] });
    expect(overlayReview(file, map).fields.note).toBe("확인");
    expect(overlayReview(other, map)).toBe(other);
    expect(overlayReview(artifact, map).reviewStatus).toBe("excluded");
    expect(overlayReview(hit, map).reviewStatus).toBe("relevant");
  });

  it("a row whose mark left the board keeps that mark's version (audit 2026-11-29 #6/#8)", () => {
    // Cleared (or assignment-only) marks are not on the board, but every write advanced them: the
    // next write from that row (an undo of the clear, an assignment) must expect that version, not 0.
    const map = buildReviewMap([], true, [
      {
        target_type: "file_record",
        target_id: "12",
        version: 4,
        collection: "files",
        kind: "",
        locator: "/candidates/1",
      },
    ]);
    const cleared = COLLECTIONS.files.mapRow({ path: "C:/e/a.txt" }, 1, { ref: { id: "files" } });
    const never = COLLECTIONS.files.mapRow({ path: "C:/e/b.txt" }, 2, { ref: { id: "files" } });
    expect(overlayReview(cleared, map).fields.markVersion).toBe(4);
    expect(overlayReview(cleared, map).reviewStatus).toBe(cleared.reviewStatus);
    expect(overlayReview(never, map).fields.markVersion).toBe(0);
  });

  it("grid rows show the stored case-DB status after a reload (GET /review-map)", async () => {
    installFetch({
      "/files": filesHandler(5),
      "/review-map": () =>
        jsonResponse({ marks: [mark({ locator: "/candidates/2", status: "needs-review" })] }),
    });
    const { wrapper } = queryWrapper();
    const q: CollectionQuery = { ref: { id: "files" }, offset: 0, limit: PAGE_SIZE };
    const { result } = renderHook(() => useCollectionQuery(q, { runId: "run-1" }), { wrapper });
    await waitFor(() => expect(result.current.loadedRows[2]?.reviewStatus).toBe("needs-review"));
    expect(result.current.loadedRows[1]?.reviewStatus).toBeNull();
  });

  it("a verdict stays on its row while its write is open, whatever the server lists meanwhile", async () => {
    let stored = "needs-review";
    const calls = installFetch({
      "/files": filesHandler(5),
      "/review-map": () => jsonResponse({ marks: [mark({ locator: "/candidates/2", status: stored })] }),
    });
    const loads = () => calls.filter((call) => call.url.includes("/review-map")).length;
    const { client, wrapper } = queryWrapper();
    const q: CollectionQuery = { ref: { id: "files" }, offset: 0, limit: PAGE_SIZE };
    const { result } = renderHook(() => useCollectionQuery(q, { runId: "run-1" }), { wrapper });
    const status = () => result.current.loadedRows[2]?.reviewStatus;
    await waitFor(() => expect(status()).toBe("needs-review"));

    let answer = () => {};
    const key = result.current.loadedRows[2]?.rowKey as string;
    act(() => {
      result.current.patchRows([key], (row) => ({ ...row, reviewStatus: "relevant" }));
    });
    void trackReviewWrite("run-1", new Promise<void>((resolve) => (answer = resolve)));
    let reloaded: Promise<void> = Promise.resolve();
    await act(async () => {
      reloaded = invalidateReviewQueries(client, "run-1");
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(loads()).toBe(1);
    expect(status()).toBe("relevant");

    stored = "relevant";
    await act(async () => {
      answer();
      await reloaded;
    });
    expect(loads()).toBe(2);
    expect(status()).toBe("relevant");
  });

  it("a mark list that a write overtook is read again", async () => {
    let loads = 0;
    const list = await betweenReviewWrites("run-overtaken", false, async () => {
      loads += 1;
      if (loads === 1)
        await trackReviewWrite("run-overtaken", Promise.reject(new Error("409"))).catch(() => {});
      return loads;
    });
    expect(list).toEqual({ answer: 2, overtaken: false });
  });

  it("the first list loads while a verdict is being stored; other verdicts show and the own one stays", async () => {
    let stored = [mark({ locator: "/candidates/1", status: "excluded" })];
    installFetch({ "/files": filesHandler(5), "/review-map": () => jsonResponse({ marks: stored }) });
    let answer = () => {};
    void trackReviewWrite("run-1", new Promise<void>((resolve) => (answer = resolve)));
    const { client, wrapper } = queryWrapper();
    const q: CollectionQuery = { ref: { id: "files" }, offset: 0, limit: PAGE_SIZE };
    const { result } = renderHook(() => useCollectionQuery(q, { runId: "run-1" }), { wrapper });
    act(() => {
      result.current.patchRows(["files:/candidates/2"], (row) => ({ ...row, reviewStatus: "relevant" }));
    });
    const status = (row: number) => result.current.loadedRows[row]?.reviewStatus;
    await waitFor(() => expect(status(1)).toBe("excluded"));
    expect(status(2)).toBe("relevant");

    stored = [...stored, mark({ locator: "/candidates/2", status: "relevant" })];
    // WHY: the list of verdicts is read again by itself; the reload the write asked for came while it still loaded.
    act(() => answer());
    await waitFor(() =>
      expect(client.getQueryData<ReadonlyMap<string, unknown>>(["review-map", "run-1"])?.size).toBe(2),
    );
    expect([status(1), status(2)]).toEqual(["excluded", "relevant"]);
  });

  it("the review board lists case-DB marks (re-markable by row id) before case.json bookmarks", async () => {
    installFetch({
      "/review-map": () =>
        jsonResponse({
          marks: [
            mark({ title: "a.txt", path: "C:/e/a.txt", tags: ["북마크"] }),
            mark({ target_type: "artifact", target_id: "40", collection: "artifacts", kind: "eventlog" }),
          ],
        }),
      "/case": () =>
        jsonResponse({
          exists: true,
          case: { bookmarks: [{ bookmark_id: "b1", review: { status: "excluded" } }] },
        }),
    });
    const { wrapper } = queryWrapper();
    const q: CollectionQuery = { ref: { id: "review" }, offset: 0, limit: PAGE_SIZE };
    const { result } = renderHook(() => useCollectionQuery(q, { runId: "run-1" }), { wrapper });
    await waitFor(() => expect(result.current.total).toBe(3));
    const [first, second, third] = result.current.loadedRows;
    expect(first).toMatchObject({
      rowKey: "review:case-db:file_record:12",
      title: "a.txt",
      sourcePath: "C:/e/a.txt",
      reviewStatus: "relevant",
      tags: ["북마크"],
      ref: { caseDbId: 12 },
    });
    expect(first?.fields).toMatchObject({
      targetType: "file_record",
      pointer: "/candidates/1",
      store: "case-db",
    });
    expect(second?.fields).toMatchObject({ targetType: "artifact", sourceCommand: "artifacts:eventlog" });
    expect(third).toMatchObject({ rowKey: "review:bookmark:b1", reviewStatus: "excluded" });
  });

  it("exposes review-map errors from useReviewMap and recovers on refetch (review #14)", async () => {
    let fail = true;
    installFetch({
      "/review-map": () =>
        fail
          ? jsonResponse({ detail: "검토 DB 열기 실패" }, 500)
          : jsonResponse({ marks: [mark({ locator: "/candidates/1", status: "relevant" })] }),
    });
    const { wrapper } = queryWrapper();
    const { result } = renderHook(() => useReviewMap("run-1"), { wrapper });
    await waitFor(() => expect(result.current.error?.message).toContain("검토 DB 열기 실패"));
    expect(result.current.map).toBeUndefined();

    fail = false;
    act(() => {
      result.current.refetch();
    });
    await waitFor(() => expect(result.current.error).toBeNull());
    expect(result.current.map?.get("files||/candidates/1")?.status).toBe("relevant");
  });

  it("renders a warning banner with retry above DataGrid when /review-map fails (review #14)", async () => {
    let fail = true;
    installFetch({
      "/files": filesHandler(3),
      "/review-map": () =>
        fail
          ? jsonResponse({ detail: "검토 DB 오류" }, 500)
          : jsonResponse({ marks: [mark({ locator: "/candidates/0", status: "relevant" })] }),
    });
    useAppStore.getState().navigate({ runId: "run-1", collection: "files" });
    renderWithClient(<DataGrid />);

    const banner = await screen.findByTestId("grid-review-map-error");
    expect(banner.textContent).toContain("검토 DB 오류");
    const retry = banner.querySelector("button");
    expect(retry).not.toBeNull();

    fail = false;
    fireEvent.click(retry as HTMLButtonElement);
    await waitFor(() => expect(screen.queryByTestId("grid-review-map-error")).toBeNull());
  });
});

it("keeps board DB identity separate from its source locator and bookmark file", () => {
  const board = (raw: Record<string, unknown>) =>
    COLLECTIONS.review.mapRow(raw, 0, { ref: { id: "review" } });
  const doc = board({ ...mark({ collection: "docs", target_type: "indexed_document" }), _store: "case-db" });
  expect(reviewLocatorTarget(doc)).toEqual({ collection: "docs", kind: "", locator: "/candidates/1" });
  expect(reviewTargetOf(doc)).toEqual({ target_type: "indexed_document", target_id: "12" });
  const analysis = board({
    ...mark({
      collection: "analysis",
      kind: "job",
      locator: "/rows/2",
      target_type: "analysis_row",
      target_id: "job/2",
    }),
    _store: "case-db",
  });
  expect(reviewLocatorTarget(analysis)).toEqual({ collection: "analysis", kind: "job", locator: "/rows/2" });
  expect(reviewTargetOf(analysis)).toEqual({ target_type: "analysis_row", target_id: "job/2" });
  const bookmark = board({
    reference: { command: "artifacts", pointer: "/artifacts/4", file: "artifacts_browser.json" },
  });
  expect(reviewTargetOf(bookmark)).toEqual({
    collection: "artifacts",
    kind: "browser",
    locator: "/artifacts/4",
  });
});

it("links a document result to both visible and hidden candidate versions", () => {
  const m = mark({
    collection: "docs",
    target_type: "indexed_document",
    locator: "/candidates/7",
    results_locator: "/results/0",
    note: "memo",
    tags: ["work"],
    version: 3,
  });
  const result = COLLECTIONS.docs.mapRow({ path: "x" }, 0, { ref: { id: "docs" } });
  expect(overlayReview(result, buildReviewMap([m], true))).toMatchObject({
    reviewStatus: "relevant",
    tags: ["work"],
    fields: { note: "memo", markVersion: 3 },
  });
  expect(overlayReview(result, buildReviewMap([], true, [m])).fields.markVersion).toBe(3);
  rememberReviewMarks("aliases", [m], false);
  expect(currentVersion("aliases", { locator: "docs||/results/0" })).toBe(3);
});

it("does not infer absence or allow an unchecked note beyond the mark limit", async () => {
  const calls = installFetch({
    "/review-map": () => jsonResponse({ marks: [], truncated: true }),
    "/case-db/ensure": () => jsonResponse({ database: "test", case_id: "test" }),
    "/review-batch": () => jsonResponse({}),
  });
  const { wrapper } = queryWrapper();
  const { result } = renderHook(() => useReviewMap("cut"), { wrapper });
  await waitFor(() => expect(result.current.limited).toBe(true));
  expect(result.current.error).toBeNull();
  const row = overlayReview(
    COLLECTIONS.files.mapRow({ path: "x" }, 0, { ref: { id: "files" } }),
    result.current.map,
  );
  expect(row.fields.reviewUnknown).toBe(true);
  await applyNote("cut", [row], "first");
  expect(calls.at(-1)?.body).toMatchObject({ targets: [{ expected_version: 0 }] });
});

it("invalidates both live review search caches only for the edited run", async () => {
  const { client } = queryWrapper();
  const keys = [
    ["collection", "one", "search", "", "", { keywords: ["review:relevant"] }, "page", 0],
    ["search-count", "one", "(tag:ok OR note:x)"],
    ["search-count", "two", "bookmark:true"],
    ["search-count", "one", "ordinary"],
  ];
  for (const key of keys) client.setQueryData(key, {});
  await invalidateReviewQueries(client, "one");
  expect(keys.map((k) => client.getQueryState(k)?.isInvalidated)).toEqual([true, true, false, false]);
});
