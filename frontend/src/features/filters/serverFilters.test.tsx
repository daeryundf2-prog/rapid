import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useGridLocalStore } from "../grid/adapter";
import { DataGrid } from "../grid/DataGrid";
import {
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
  WAIT_FOR,
} from "../grid/testSupport";
import { filterStatusText } from "./FilterBar";
import { EMPTY_FILTERS, type FilterState, partitionFilters } from "./filterModel";

let restoreLayout: () => void;

beforeEach(() => {
  resetGridStore();
  restoreLayout = mockLayout();
});

afterEach(() => {
  cleanup();
  restoreLayout();
  vi.unstubAllGlobals();
});

describe("server-side type and quick filters (console gap #1)", () => {
  const f = (over: Partial<FilterState>): FilterState => ({ ...EMPTY_FILTERS, ...over });

  it.each(["artifacts", "files", "timeline", "docs", "indicators", "analysis"] as const)(
    "routes 유형 filter to server for %s",
    (id) => {
      const plan = partitionFilters({ id }, f({ types: ["sample-type"] }));
      expect(plan.server.artifactTypes).toEqual(["sample-type"]);
      expect(plan.serverLabels).toContain("유형");
      expect(plan.clientLabels).not.toContain("유형");
    },
  );

  it("formats status line without loaded-only warning when server handles types", () => {
    const text = filterStatusText(
      {
        serverLabels: ["유형"],
        clientLabels: [],
        loaded: 5,
        shown: 5,
        serverTotal: 5,
        matched: 5,
        capped: false,
        truncated: false,
      },
      true,
    );
    expect(text).toContain("서버 필터: 유형");
    expect(text).not.toContain("불러온");
  });

  it("sends quick filter q= to server for files and finds matches beyond page 1", async () => {
    const allFiles = Array.from({ length: 600 }, (_, i) => ({
      path: `C:\\synth\\file-${i}.txt`,
      name: `file-${i}.txt`,
      extension: ".txt",
      size: 100 + i,
      categories: ["documents"],
      modified_at: "2025-05-26T00:00:00Z",
    }));
    const calls = installFetch({
      "/api/runs/r1/files": (url) => {
        const offset = Number(url.searchParams.get("offset") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "250");
        const q = (url.searchParams.get("q") ?? "").trim().toLowerCase();
        const filtered = q
          ? allFiles
              .map((row, idx) => ({ ...row, record_index: idx }))
              .filter((row) => row.name.toLowerCase().includes(q) || row.path.toLowerCase().includes(q))
          : allFiles.map((row, idx) => ({ ...row, record_index: idx }));
        const pageRows = filtered.slice(offset, offset + limit);
        if (q) {
          return jsonResponse({
            candidates: pageRows,
            record_count: allFiles.length,
            matched: filtered.length,
            pagination: {
              offset,
              limit,
              returned: pageRows.length,
              total: filtered.length,
              matched: filtered.length,
              has_more: offset + pageRows.length < filtered.length,
              filtered: true,
              scanned: allFiles.length,
              truncated: false,
            },
          });
        }
        return jsonResponse({
          candidates: pageRows,
          pagination: {
            offset,
            limit,
            returned: pageRows.length,
            total: allFiles.length,
            has_more: offset + pageRows.length < allFiles.length,
          },
        });
      },
    });

    useGridLocalStore.getState().setRoute({ runId: "r1", collection: { id: "files" } });
    renderWithClient(<DataGrid runId="r1" collection={{ id: "files" }} />);
    await waitFor(
      () => expect(screen.getByTestId("grid-footer-total").textContent).toContain("600건"),
      WAIT_FOR,
    );

    const input = screen.getByPlaceholderText(/이 목록에서 찾기/);
    fireEvent.change(input, { target: { value: "file-512" } });

    await waitFor(
      () => expect(calls.some((c) => c.url.includes("/files?") && c.url.includes("q=file-512"))).toBe(true),
      WAIT_FOR,
    );
    await waitFor(
      () => expect(document.querySelector('[data-row-key="files:/candidates/512"]')).toBeTruthy(),
      WAIT_FOR,
    );
    expect(screen.getByTestId("grid-footer-total").textContent).toContain("1건");
    expect(screen.queryByText(/서버 필터 미지원/)).toBeNull();
    expect(screen.queryByText(/불러온 [0-9]+행에서만/)).toBeNull();
  });
});
