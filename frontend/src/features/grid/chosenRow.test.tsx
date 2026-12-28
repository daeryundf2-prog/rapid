/**
 * WHY: every case here wrote a verdict to an evidence row the examiner was not looking at. It goes only to the row that
 * the list on screen highlights.
 */
import { act, cleanup, fireEvent, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { connectGridToShell } from "../../app/gridBridge";
import { connectViewerToShell } from "../../app/viewerBridge";
import { registerCommands, resetCommandRegistry, runCommand } from "../../commands/registry";
import { reviewCommands } from "../../commands/review";
import { NO_LIST_REASON, reviewScope } from "../../commands/verdict";
import type { GridRow } from "../../contracts/collection";
import { serializeRoute } from "../../router";
import { resetAppStore, useAppStore } from "../../state/store";
import { resetRowSources } from "../review/rowSource";
import { getViewerTarget, resetViewerAdapter, setViewerTarget } from "../viewer/adapter";
import { MapView } from "../views/MapView";
import { ThumbnailView } from "../views/ThumbnailView";
import { useGridLocalStore } from "./adapter";
import { makeRef, makeRow } from "./columns/common";
import { noteRowPlace, useAddressRow } from "./cursorRow";
import { DataGrid } from "./DataGrid";
import { resetCaseDbHandles } from "./reviewActions";
import {
  fileCandidates,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "./testSupport";

const store = () => useAppStore.getState();
const rows = () => screen.queryAllByRole("row").filter((el) => el.hasAttribute("data-index"));
const rowOf = (id: number) => rows().find((el) => el.textContent?.includes(`file-${id}.txt`)) as HTMLElement;
const highlighted = () => rows().filter((el) => el.tabIndex === 0);
let offs: Array<() => void> = [];
let calls: ReturnType<typeof installFetch> = [];
const judged = () =>
  calls
    .filter((c) => c.url.endsWith("/review-batch"))
    .flatMap((c) => (c.body as { targets: Array<{ locator: string }> }).targets.map((t) => t.locator));

const photo = (index: number, details: object) => ({
  artifact_type: "media-image",
  path: `C:/p/${index}.jpg`,
  record_index: index,
  details,
});

beforeEach(() => {
  resetCommandRegistry();
  resetRowSources();
  resetCaseDbHandles();
  resetViewerAdapter();
  resetGridStore();
  window.history.replaceState(null, "", "/v2/");
  resetAppStore({ route: { runId: "run-1", collection: "files" } });
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, runId: "run-1", collection: { id: "files" }, q: "", rowRef: null },
  }));
  registerCommands(reviewCommands(null));
  offs = [mockLayout(), connectGridToShell(), connectViewerToShell()];
  calls = installFetch({
    "/files": () =>
      jsonResponse({
        candidates: fileCandidates(0, 12).map((row, i) => ({ ...row, candidate_index: i })),
        total: 12,
        offset: 0,
        limit: 200,
      }),
    "/artifacts": () =>
      jsonResponse({
        artifacts: {
          "media-image": {
            record_count: 2,
            matched: 2,
            pagination: { filtered: true, has_more: false, matched: 2 },
            artifacts: [0, 1].map((i) => photo(i, { gps_latitude: 37.48, gps_longitude: 126.94 + i })),
          },
        },
      }),
    "/search/query": (_url, init) => {
      const { q } = JSON.parse(String(init?.body)) as { q: string };
      if (q.includes("wallet")) return jsonResponse({ detail: "검색 색인이 없습니다." }, 404);
      const found = q.includes("alpha") ? [2, 1] : [7];
      return jsonResponse({
        rows: found.map((id) => ({
          doc_id: id,
          collection: "files",
          locator: `/candidates/${id}`,
          title: `file-${id}.txt`,
          source_path: `C:/evidence/file-${id}.txt`,
        })),
        total: found.length,
        next_cursor: null,
      });
    },
    "/search": () =>
      jsonResponse({
        matches: [0, 1, 2, 3].map((i) => ({
          source: "documents",
          kind: "text",
          title: `hit-${i}.txt`,
          path: `C:/e/hit-${i}.txt`,
          pointer: `docs:/results/${i}`,
          matched_keywords: ["wallet"],
        })),
        match_count: 4,
      }),
    "/case-db/ensure": () => jsonResponse({ database: "case.db", case_id: "c" }),
    "/review-batch": () => jsonResponse({ ok: true }),
  });
});

afterEach(() => {
  cleanup();
  for (const off of offs) off();
  vi.unstubAllGlobals();
});

async function openFiles() {
  const view = renderWithClient(<DataGrid />);
  await waitFor(() => expect(rows()).toHaveLength(12));
  return view;
}

describe("a screen without a list", () => {
  it("judges nothing, although the viewer still shows the first row of the list before", async () => {
    const view = await openFiles();
    await waitFor(() => expect(store().viewerTarget?.ref.locator).toBe("/candidates/0"));
    view.unmount();
    act(() => store().navigate({ runId: "run-1", collection: "files", view: "histogram" }));
    for (const id of [
      "review.mark.relevant",
      "review.mark.include-in-report",
      "review.clear",
      "review.priority.1",
    ])
      expect(await runCommand(id), id).toEqual({ ok: false, reason: NO_LIST_REASON });
    expect(judged()).toEqual([]);
  });

  it("judges nothing after a row was chosen by hand either", async () => {
    const view = await openFiles();
    fireEvent.mouseDown(rowOf(4), { button: 0 });
    expect(reviewScope().rows.map((row) => row.title)).toEqual(["file-4.txt"]);
    view.unmount();
    act(() => store().navigate({ ...store().route, view: "histogram" }));
    expect(store().viewerTarget?.ref.locator).toBe("/candidates/4");
    expect(reviewScope()).toMatchObject({ kind: "none", rows: [], reason: NO_LIST_REASON });
  });
});

describe("the list and the viewer", () => {
  it("back in the viewer's history moves the list there: one row is highlighted, shown and judged", async () => {
    await openFiles();
    fireEvent.mouseDown(rowOf(5), { button: 0 });
    const before = getViewerTarget();
    fireEvent.mouseDown(rowOf(9), { button: 0 });
    act(() => setViewerTarget(before));
    await waitFor(() => expect(highlighted()).toEqual([rowOf(5)]));
    expect(await runCommand("review.mark.relevant")).toEqual({ ok: true });
    expect(judged()).toEqual(["/candidates/5"]);
  });

  it.each([
    ["j", 6],
    [" ", 5],
    ["Enter", 5],
  ])(
    "after back the key %j acts on the highlighted row, not on the one with the old focus",
    async (key, at) => {
      await openFiles();
      fireEvent.mouseDown(rowOf(5), { button: 0 });
      const before = getViewerTarget();
      fireEvent.mouseDown(rowOf(9), { button: 0 });
      rowOf(9).focus();
      act(() => setViewerTarget(before));
      await waitFor(() => expect(highlighted()).toEqual([rowOf(5)]));
      await waitFor(() => expect(document.activeElement).toBe(rowOf(5)));
      // WHY: the focus can still be on the old evidence row when the key comes.
      fireEvent.keyDown(rowOf(9), { key });
      expect(await runCommand("review.mark.relevant")).toEqual({ ok: true });
      expect(judged()).toEqual([`/candidates/${at}`]);
    },
  );

  it("back from a screen without a list shows the record of the highlighted row again", async () => {
    const list = await openFiles();
    fireEvent.mouseDown(rowOf(4), { button: 0 });
    const chosen = store().route;
    expect(store().viewerTarget?.sourcePath).toBe("C:/evidence/dir4/file-4.txt");
    list.unmount();
    act(() => store().navigate({ runId: "run-1", collection: "derived" }));
    expect(store().viewerTarget?.sourcePath ?? null).toBeNull();
    window.history.replaceState(null, "", `/v2/${serializeRoute(chosen)}`);
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate"));
      store().syncRouteFromLocation(chosen);
    });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(highlighted()).toEqual([rowOf(4)]));
    await waitFor(() => expect(store().viewerTarget?.sourcePath).toBe("C:/evidence/dir4/file-4.txt"));
    expect(store().viewerRow?.title).toBe("file-4.txt");
    expect(document.activeElement).toBe(rowOf(4));
    fireEvent.keyDown(rowOf(4), { key: "J", shiftKey: true });
    await waitFor(() =>
      expect(store().selectedRowKeys).toEqual(["files:/candidates/4", "files:/candidates/5"]),
    );
  });

  it("after back a range starts at the highlighted row", async () => {
    await openFiles();
    fireEvent.mouseDown(rowOf(5), { button: 0 });
    const before = getViewerTarget();
    fireEvent.mouseDown(rowOf(9), { button: 0 });
    act(() => setViewerTarget(before));
    await waitFor(() => expect(highlighted()).toEqual([rowOf(5)]));
    fireEvent.keyDown(rowOf(5), { key: "J", shiftKey: true });
    await waitFor(() =>
      expect(store().selectedRowKeys).toEqual(["files:/candidates/5", "files:/candidates/6"]),
    );
  });

  it("a row of the list before that a new search holds too can be judged there", async () => {
    await openFiles();
    fireEvent.mouseDown(rowOf(2), { button: 0 });
    for (const q of ["beta", "alpha"]) {
      act(() => store().openCollection("search", { q }));
      await waitFor(() => expect(rows()).toHaveLength(q === "beta" ? 1 : 2));
    }
    await waitFor(() => expect(highlighted()).toEqual([rowOf(2)]));
    expect(reviewScope().rows.map((row) => row.title)).toEqual(["file-2.txt"]);
  });

  it("an address with another row of the list moves the list there too", async () => {
    await openFiles();
    fireEvent.mouseDown(rowOf(9), { button: 0 });
    act(() =>
      store().syncRouteFromLocation({
        ...store().route,
        row: { collection: "files", locator: "/candidates/3" },
      }),
    );
    await waitFor(() => expect(highlighted()).toEqual([rowOf(3)]));
    expect(reviewScope().rows.map((row) => row.title)).toEqual(["file-3.txt"]);
  });

  it("back in a search without an index moves the list to the hit that the viewer shows", async () => {
    act(() => store().navigate({ runId: "run-1", collection: "search", q: "wallet" }));
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(rows()).toHaveLength(4));
    const hit = (id: number) => rows().find((el) => el.textContent?.includes(`hit-${id}.txt`)) as HTMLElement;
    fireEvent.mouseDown(hit(1), { button: 0 });
    const before = getViewerTarget();
    fireEvent.mouseDown(hit(3), { button: 0 });
    act(() => setViewerTarget(before));
    await waitFor(() => expect(highlighted()).toEqual([hit(1)]));
    expect(reviewScope()).toMatchObject({ kind: "row", rows: [{ sourcePath: "C:/e/hit-1.txt" }] });
  });

  it("no row is judged while the viewer shows one that the list does not have", async () => {
    await openFiles();
    fireEvent.mouseDown(rowOf(2), { button: 0 });
    act(() =>
      setViewerTarget({
        runId: "run-1",
        ref: { collection: "artifacts", kind: "browser", locator: "/artifacts/0" },
        sourcePath: "C:/other",
      }),
    );
    expect(reviewScope()).toMatchObject({ kind: "none", rows: [] });
    fireEvent.mouseDown(rowOf(2), { button: 0 });
    expect(reviewScope().rows.map((row) => row.title)).toEqual(["file-2.txt"]);
  });
});

describe("지도", () => {
  it("judges the row opened there although a row of the table is still ticked", async () => {
    act(() =>
      store().navigate({ runId: "run-1", collection: "artifacts", kind: "media-image", view: "map" }),
    );
    renderWithClient(<MapView />);
    const open = await screen.findAllByRole("button", { name: /원본 열기/ });
    act(() => store().setSelectedRows(["artifacts:media-image:/artifacts/0"]));
    fireEvent.click(open[1] as HTMLElement);
    expect(await runCommand("review.mark.excluded")).toEqual({ ok: true });
    expect(judged()).toEqual(["/artifacts/1"]);
  });

  it("judges only the row opened there, marks it in the table and shows its new verdict in the viewer", async () => {
    act(() =>
      store().navigate({ runId: "run-1", collection: "artifacts", kind: "media-image", view: "map" }),
    );
    renderWithClient(<MapView />);
    const open = await screen.findAllByRole("button", { name: /원본 열기/ });
    act(() =>
      store().setViewerTarget(
        {
          runId: "run-1",
          ref: { collection: "artifacts", kind: "media-image", locator: "/artifacts/0" },
          sourcePath: "C:/p/0.jpg",
        },
        { syncUrl: false },
      ),
    );
    expect(reviewScope().rows).toEqual([]);
    fireEvent.click(open[1] as HTMLElement);
    expect(open[1]?.closest("tr")?.getAttribute("aria-current")).toBe("true");
    expect(await runCommand("review.mark.excluded")).toEqual({ ok: true });
    expect(judged()).toEqual(["/artifacts/1"]);
    await waitFor(() => expect(store().viewerRow?.reviewStatus).toBe("excluded"));
  });
});

describe("썸네일", () => {
  it("after back Space ticks the picture that the viewer shows, not the one with the old focus", async () => {
    act(() =>
      store().navigate({ runId: "run-1", collection: "artifacts", kind: "media-image", view: "thumbnails" }),
    );
    renderWithClient(<ThumbnailView />);
    const tile = (i: number) => document.querySelector(`[data-thumb-index="${i}"]`) as HTMLElement;
    await waitFor(() => expect(tile(1)).toBeTruthy());
    fireEvent.click(tile(0));
    const before = getViewerTarget();
    act(() => tile(1).focus());
    fireEvent.click(tile(1));
    act(() => setViewerTarget(before));
    await waitFor(() => expect(document.activeElement).toBe(tile(0)));
    fireEvent.keyDown(tile(1), { key: " " });
    expect(store().selectedRowKeys).toEqual(["artifacts:media-image:/artifacts/0"]);
  });

  it("judges no picture while the viewer shows none", async () => {
    act(() =>
      store().navigate({ runId: "run-1", collection: "artifacts", kind: "media-image", view: "thumbnails" }),
    );
    renderWithClient(<ThumbnailView />);
    await waitFor(() => expect(document.querySelectorAll("[data-thumb-index]")).toHaveLength(2));
    act(() => store().setViewerTarget(null));
    expect(reviewScope()).toMatchObject({ kind: "none", rows: [] });
    fireEvent.click(document.querySelector('[data-thumb-index="1"]') as HTMLElement);
    expect(reviewScope().rows.map((row) => row.ref.locator)).toEqual(["/artifacts/1"]);
  });
});

describe("a row on a page that was dropped", () => {
  it("is loaded again from the place it had, then chosen", () => {
    const row = (id: number) => makeRow(makeRef("docs", `/candidates/${id}`), { title: `d${id}` });
    noteRowPlace("docs", row(424), 767);
    const ensureRange = vi.fn();
    const restoreCursor = vi.fn();
    const refs = {
      cursorRef: { current: null },
      addressPending: { current: null },
      restoredRow: { current: true },
    };
    const empty = () => undefined;
    const loaded = (index: number) => (index === 767 ? row(424) : undefined);
    const view = renderHook(
      ({ getDisplayRow }) =>
        useAddressRow({
          rowRef: makeRef("docs", "/candidates/424"),
          listed: () => true,
          list: { displayCount: 1500, getDisplayRow },
          listing: "docs",
          ensureRange,
          near: 3,
          ...refs,
          restoreCursor,
          scrollTo: vi.fn(),
        }),
      { initialProps: { getDisplayRow: empty as (index: number) => GridRow | undefined } },
    );
    expect(ensureRange).toHaveBeenCalledWith(767, 767);
    expect(restoreCursor).not.toHaveBeenCalled();
    view.rerender({ getDisplayRow: loaded });
    expect(restoreCursor).toHaveBeenCalledWith(767, "docs:/candidates/424");
  });
});
