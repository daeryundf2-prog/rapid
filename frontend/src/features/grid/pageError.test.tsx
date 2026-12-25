// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { cleanup, configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DataGrid } from "./DataGrid";
import {
  fileCandidates,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "./testSupport";

configure({ asyncUtilTimeout: 5000 });

let restoreLayout: () => void;

beforeEach(() => {
  resetGridStore();
  window.localStorage.clear();
  restoreLayout = mockLayout();
});

afterEach(() => {
  cleanup();
  restoreLayout();
  vi.unstubAllGlobals();
});

describe("DataGrid next-page error recovery", () => {
  it("shows an alert with a retry button when page 2 fails after page 1 loaded, and recovers on retry", async () => {
    let failPage2 = true;
    const total = 500;
    const calls = installFetch({
      "/files": (url) => {
        const offset = Number(url.searchParams.get("offset") ?? 0);
        const limit = Number(url.searchParams.get("limit") ?? 250);
        if (offset >= 250 && failPage2) {
          return jsonResponse({ detail: "page 2 failed" }, 500);
        }
        return jsonResponse({
          candidates: fileCandidates(offset, Math.min(offset + limit, total)),
          total,
          offset,
          limit,
        });
      },
    });

    renderWithClient(<DataGrid />);

    await waitFor(() => expect(screen.getByTestId("filter-result-count").textContent).toBe("500건"));
    expect(screen.getAllByText("file-0.txt").length).toBeGreaterThan(0);

    const grid = screen.getByRole("grid");
    Object.defineProperty(grid, "scrollTop", { configurable: true, value: 245 * 28 });
    fireEvent.scroll(grid);

    await waitFor(() => expect(calls.some((c) => c.url.includes("offset=250"))).toBe(true));

    const alert = await screen.findByTestId("error-state");
    expect(alert.textContent).toContain("목록을 불러오지 못했습니다.");
    expect(alert.textContent).toContain("page 2 failed");
    expect(screen.getAllByText("file-245.txt").length).toBeGreaterThan(0);
    const retry = within(alert).getByRole("button", { name: "다시 불러오기" });
    expect(retry).toBeTruthy();

    failPage2 = false;
    const page2CallsBefore = calls.filter((c) => c.url.includes("offset=250")).length;
    fireEvent.click(retry);

    await waitFor(() =>
      expect(calls.filter((c) => c.url.includes("offset=250")).length).toBeGreaterThan(page2CallsBefore),
    );
    await waitFor(() => expect(screen.queryByTestId("error-state")).toBeNull());
    await waitFor(() => expect(screen.getAllByText("file-250.txt").length).toBeGreaterThan(0));
  });
});
