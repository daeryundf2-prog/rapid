import { expect, it } from "vitest";
import { gridEmptyState } from "./gridStatus";

it("an empty search that did not look at everything is not told as none", () => {
  const empty = (partial: boolean) =>
    gridEmptyState({
      runId: "r1",
      ref: { id: "search" },
      hasKeywords: true,
      sortBuilding: false,
      filteredListing: true,
      clientTextFilter: false,
      compactMode: false,
      emptyText: undefined,
      folderOnly: false,
      partial,
    }).text;
  expect(empty(true)).toContain("없다고 볼 수 없습니다");
  expect(empty(false)).toBe("조건에 맞는 행이 없습니다.");
});
