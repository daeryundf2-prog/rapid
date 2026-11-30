// biome-ignore-all lint/a11y: the grid is an ARIA widget driven through its container
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { announce } from "../../a11y";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import {
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  queryWrapper,
  resetGridStore,
} from "./testSupport";

vi.mock("../../a11y", async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return { ...actual, announce: vi.fn() };
});

let restoreLayout: () => void;
beforeEach(() => {
  resetGridStore();
  restoreLayout = mockLayout();
  vi.mocked(announce).mockClear();
});
afterEach(() => {
  cleanup();
  restoreLayout();
  vi.unstubAllGlobals();
  vi.mocked(announce).mockClear();
});

const dataRows = () => screen.queryAllByRole("row").filter((row) => row.hasAttribute("data-index"));
const selectedCount = () => useGridLocalStore.getState().selectedKeys.size;

/** 1,000 files, 250 per page; every page past the first waits for `release()`. */
function heldPages(failOffset?: number) {
  const files = filesHandler(1000);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  installFetch({
    "/files": async (url, init) => {
      const offset = Number(url.searchParams.get("offset") ?? 0);
      if (offset === failOffset) return jsonResponse({ detail: "boom" }, 404);
      if (offset >= 250) await gate;
      return files(url, init);
    },
  });
  return () => act(async () => release());
}

/** Shift+End from the first row: selects the loaded page and leaves the rest pending. */
async function shiftEnd() {
  const { wrapper } = queryWrapper();
  render(<DataGrid />, { wrapper });
  await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));
  fireEvent.keyDown(dataRows()[0] as HTMLElement, { key: "End", shiftKey: true });
  await waitFor(() => expect(selectedCount()).toBe(250));
}

/** Let the released pages land (and any effect they trigger run). */
async function settle() {
  await waitFor(() => expect(screen.getByRole("grid").getAttribute("aria-busy")).not.toBe("true"));
  await act(async () => new Promise((resolve) => setTimeout(resolve, 50)));
}

describe("grid range selection across unloaded pages", () => {
  it("loads the pages a range spans and selects the whole range", async () => {
    // 1,000 rows, 250 per page: Shift+End from the first row reaches past the loaded page.
    installFetch({ "/files": filesHandler(1000) });
    const { wrapper } = queryWrapper();
    render(<DataGrid />, { wrapper });
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));

    fireEvent.keyDown(dataRows()[0] as HTMLElement, { key: "End", shiftKey: true });

    await waitFor(() => expect(selectedCount()).toBe(1000));
    const calls = vi.mocked(announce).mock.calls.map(([text]) => String(text));
    expect(calls.some((text) => text.includes("불러오는 중"))).toBe(true);
  });

  it("does not re-select the range when Escape cleared it before the pages arrived", async () => {
    const release = heldPages();
    await shiftEnd();

    fireEvent.keyDown(screen.getByRole("grid"), { key: "Escape" });
    expect(selectedCount()).toBe(0);

    await release();
    await settle();
    expect(selectedCount()).toBe(0);
  });

  it("drops the pending range when the grid enters another listing", async () => {
    const release = heldPages();
    await shiftEnd();

    // What a collection / folder / run switch does to the selection.
    act(() => useGridLocalStore.getState().enterSelectionScope("another-listing"));
    expect(selectedCount()).toBe(0);

    await release();
    await settle();
    expect(selectedCount()).toBe(0);
  });

  it("stops filling the range once a page of it failed", async () => {
    const release = heldPages(250);
    await shiftEnd();
    // The failed page means the span can never complete.
    await waitFor(() => expect(screen.queryByText(/불러오지 못했/)).not.toBeNull());

    // Another writer (the selection bar, a batch command) changes the selection afterwards.
    act(() => useGridLocalStore.getState().select(["only-this"]));

    await release();
    await settle();
    expect([...useGridLocalStore.getState().selectedKeys]).toEqual(["only-this"]);
  });
});
