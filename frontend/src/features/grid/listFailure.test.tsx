import { cleanup, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { NO_SERVER_REASON } from "../../api/client";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import { installFetch, jsonResponse, mockLayout, renderWithClient, resetGridStore } from "./testSupport";

let restoreLayout: () => void = () => {};
beforeEach(() => {
  resetGridStore();
  restoreLayout = mockLayout(800, 600);
  useGridLocalStore.setState((s) => ({ route: { ...s.route, runId: "run-1", collection: { id: "files" } } }));
});
afterEach(() => {
  cleanup();
  restoreLayout();
  vi.unstubAllGlobals();
});

it.each([
  ["a server error", () => jsonResponse({ detail: "시험용 서버 오류" }, 500), "시험용 서버 오류"],
  [
    "a lost connection",
    () => {
      throw new TypeError("Failed to fetch");
    },
    NO_SERVER_REASON,
  ],
])("%s of the file list is never shown as 0 rows", async (_name, answer, reason) => {
  installFetch({ "/files": answer });
  renderWithClient(<DataGrid />);
  const card = await screen.findByText(/목록을 불러오지 못했습니다\./, undefined, { timeout: 5000 });
  expect(card.textContent).toContain(reason);
  expect(screen.getByTestId("filter-result-count").textContent).toBe("불러오지 못함");
  expect(screen.getByTestId("grid-footer-total").textContent).toBe("목록을 불러오지 못함");
  expect(document.body.textContent).not.toMatch(/(^|\D)0건|Failed to fetch/);
});
