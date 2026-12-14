// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { act, cleanup, configure, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useGridLocalStore } from "./adapter";
import * as common from "./columns/common";
import { DataGrid } from "./DataGrid";
import { filesHandler, installFetch, mockLayout, renderWithClient, resetGridStore } from "./testSupport";

configure({ asyncUtilTimeout: 5000 });

let restoreLayout: () => void;

beforeEach(() => {
  resetGridStore();
  window.localStorage.clear();
  restoreLayout = mockLayout(1000, 600);
});

afterEach(() => {
  cleanup();
  restoreLayout();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function rowTexts(): string[] {
  return screen
    .getAllByRole("row")
    .filter((el) => el.hasAttribute("data-row-key"))
    .map((el) => el.textContent ?? "");
}

describe("DataGrid RowView memoization", () => {
  it("does not re-render visible rows on an unrelated toast update and keeps text identical", async () => {
    installFetch({ "/files": filesHandler(20) });
    const rowMarkSpy = vi.spyOn(common, "rowMark");

    renderWithClient(<DataGrid />);
    await waitFor(() => expect(screen.getByTestId("grid-footer-total").textContent).toBe("총 20건"));
    const beforeTexts = rowTexts();
    expect(beforeTexts.length).toBeGreaterThanOrEqual(10);

    rowMarkSpy.mockClear();
    act(() => {
      useGridLocalStore.getState().pushToast("무관한 알림", "info");
    });

    expect(rowMarkSpy).toHaveBeenCalledTimes(0);
    expect(rowTexts()).toEqual(beforeTexts);
  });

  it("re-renders only the two rows whose focus changed when moving with J", async () => {
    installFetch({ "/files": filesHandler(20) });
    const rowMarkSpy = vi.spyOn(common, "rowMark");

    renderWithClient(<DataGrid />);
    await waitFor(() => expect(screen.getByTestId("grid-footer-total").textContent).toBe("총 20건"));
    const beforeTexts = rowTexts();
    expect(beforeTexts.length).toBeGreaterThanOrEqual(10);

    const grid = screen.getByRole("grid");
    rowMarkSpy.mockClear();
    fireEvent.keyDown(grid, { key: "j" });

    await waitFor(() => {
      const focused = screen.getAllByRole("row").find((r) => r.classList.contains("is-focused"));
      expect(focused?.getAttribute("data-index")).toBe("1");
    });

    expect(rowMarkSpy).toHaveBeenCalledTimes(2);
    expect(rowTexts()).toEqual(beforeTexts);
  });

  it("keeps compact-mode rows memoized on an unrelated toast update", async () => {
    installFetch({ "/files": filesHandler(20) });
    const rowMarkSpy = vi.spyOn(common, "rowMark");

    renderWithClient(<DataGrid />);
    await waitFor(() => expect(screen.getByTestId("grid-footer-total").textContent).toBe("총 20건"));

    const sizeBtn = screen.getByRole("button", { name: /^크기/ });
    fireEvent.click(sizeBtn);
    await waitFor(() => expect(rowTexts().length).toBeGreaterThanOrEqual(10));
    const beforeTexts = rowTexts();

    rowMarkSpy.mockClear();
    act(() => {
      useGridLocalStore.getState().pushToast("정렬 중 알림", "info");
    });

    expect(rowMarkSpy).toHaveBeenCalledTimes(0);
    expect(rowTexts()).toEqual(beforeTexts);
  });
});
