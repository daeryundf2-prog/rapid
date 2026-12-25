/** WHY: evidence order: A Shift range belongs to the list it was drawn on: another filter or sort never moves it to other rows. */
import { act, cleanup, fireEvent, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { useFilterStore } from "../filters/filterStore";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import {
  fileCandidates,
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
  WAIT_FOR,
} from "./testSupport";

let restoreLayout: () => void;
beforeEach(() => {
  resetGridStore();
  restoreLayout = mockLayout();
});
afterEach(() => {
  cleanup();
  restoreLayout();
  useFilterStore.getState().patchFilters({ ext: [] });
  vi.unstubAllGlobals();
});

const at = (index: number) =>
  waitFor(() => {
    const row = document.querySelector<HTMLElement>(`[role="row"][data-index="${index}"]`);
    if (!row) throw new Error(`row ${index} is not shown yet`);
    return row;
  }, WAIT_FOR);

/** WHY: evidence order: 600 .txt files; with `extension=log` another 400-row list. */
function twoLists(gate?: Promise<void>) {
  const txt = filesHandler(600);
  return async (url: URL, init?: RequestInit) => {
    const offset = Number(url.searchParams.get("offset") ?? 0);
    const limit = Number(url.searchParams.get("limit") ?? 0);
    if (url.searchParams.has("extension")) {
      const rows = fileCandidates(10_000 + offset, 10_000 + Math.min(offset + limit, 400)).map((row) => ({
        ...row,
        extension: ".log",
        record_index: Number(/file-(\d+)/.exec(row.name)?.[1]),
      }));
      return jsonResponse({
        candidates: rows,
        record_count: 600,
        matched: 400,
        pagination: {
          offset,
          limit,
          returned: rows.length,
          total: 400,
          matched: 400,
          has_more: false,
          filtered: true,
        },
      });
    }
    if (offset >= 250) await gate;
    return txt(url, init);
  };
}

const selected = () => [...useGridLocalStore.getState().selectedKeys];

it("rows of a new filter are never added to a range still loading on the old list", async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  installFetch({ "/files": twoLists(gate) });
  renderWithClient(<DataGrid />);
  const first = await at(0);
  fireEvent.keyDown(first, { key: "End", shiftKey: true });
  const chosen = selected();
  expect(chosen).toHaveLength(250);
  act(() => useFilterStore.getState().patchFilters({ ext: ["log"] }));
  await waitFor(() => expect(document.body.textContent).toContain("file-10000"), WAIT_FOR);
  await act(async () => release());
  expect(selected()).toEqual(chosen);
}, 20_000);

it("Shift+click after a filter change does not start from a row number of the old list", async () => {
  installFetch({ "/files": twoLists() });
  renderWithClient(<DataGrid />);
  fireEvent.mouseDown(await at(8), { button: 0 });
  act(() => useFilterStore.getState().patchFilters({ ext: ["log"] }));
  await waitFor(() => expect(document.body.textContent).toContain("file-10000"), WAIT_FOR);
  fireEvent.mouseDown(await at(2), { button: 0, shiftKey: true });
  expect(selected()).toHaveLength(0);
  fireEvent.mouseDown(await at(4), { button: 0, shiftKey: true });
  expect(selected()).toHaveLength(3);
}, 20_000);
