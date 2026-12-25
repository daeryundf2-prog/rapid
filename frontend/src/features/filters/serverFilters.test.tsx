import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mockLayout, resetGridStore } from "../grid/testSupport";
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
        matched: 5,
        capped: false,
        truncated: false,
      },
      true,
    );
    expect(text).toContain("서버 필터: 유형");
    expect(text).not.toContain("불러온");
  });
});
