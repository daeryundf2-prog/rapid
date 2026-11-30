// biome-ignore-all lint/a11y: the grid is an ARIA widget driven through its container
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { announce } from "../../a11y";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import { filesHandler, installFetch, mockLayout, queryWrapper, resetGridStore } from "./testSupport";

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

describe("grid range selection across unloaded pages", () => {
  it("loads the pages a range spans and selects the whole range", async () => {
    // 1,000 rows, 250 per page: Shift+End from the first row reaches past the loaded page.
    installFetch({ "/files": filesHandler(1000) });
    const { wrapper } = queryWrapper();
    render(<DataGrid />, { wrapper });
    const dataRows = () =>
      screen.queryAllByRole("row").filter((row) => row.hasAttribute("data-index"));
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));

    fireEvent.keyDown(dataRows()[0] as HTMLElement, { key: "End", shiftKey: true });

    await waitFor(() =>
      expect(useGridLocalStore.getState().selectedKeys.size).toBe(1000),
    );
    const calls = vi.mocked(announce).mock.calls.map(([text]) => String(text));
    expect(calls.some((text) => text.includes("불러오는 중"))).toBe(true);
  });
});
