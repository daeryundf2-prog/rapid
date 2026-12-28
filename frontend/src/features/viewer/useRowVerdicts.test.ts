import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { hasVerdict } from "./rowVerdicts";

const target: ViewerTarget = {
  runId: "r1",
  ref: { collection: "files", locator: "/candidates/1" },
  sourcePath: "C:/evidence/a.txt",
};

const rowWith = (reviewStatus: string | null) =>
  ({
    rowKey: "files:/candidates/1",
    ref: target.ref,
    title: "a.txt",
    sourcePath: target.sourcePath,
    timestamp: null,
    tags: [],
    reviewStatus,
    fields: {},
  }) as unknown as GridRow;

describe("hasVerdict", () => {
  it("follows the stored verdict when X replaces 관련 있음", () => {
    expect(hasVerdict(rowWith(null), "relevant")).toBe(false);
    expect(hasVerdict(rowWith("relevant"), "relevant")).toBe(true);
    expect(hasVerdict(rowWith("excluded"), "relevant")).toBe(false);
    expect(hasVerdict(rowWith("excluded"), "excluded")).toBe(true);
  });
});
