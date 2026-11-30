// biome-ignore-all lint/a11y: the grid is an ARIA widget driven through its container
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { announce } from "../../a11y";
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
  it("says how many rows the range actually covers instead of dropping the rest silently", async () => {
    // 1,000 rows, 250 per page: Shift+End from the first row reaches past the loaded page.
    installFetch({ "/files": filesHandler(1000) });
    const { wrapper } = queryWrapper();
    render(<DataGrid />, { wrapper });
    const dataRows = () =>
      screen.queryAllByRole("row").filter((row) => row.hasAttribute("data-index"));
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));

    fireEvent.keyDown(dataRows()[0] as HTMLElement, { key: "End", shiftKey: true });

    await waitFor(() => {
      const calls = vi.mocked(announce).mock.calls.map(([text]) => String(text));
      expect(calls.some((text) => text.includes("불러온") && text.includes("아직 불러오지 않았습니다"))).toBe(true);
    });
  });
});
