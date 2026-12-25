import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { useRowVerdicts } from "./useRowVerdicts";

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

describe("useRowVerdicts", () => {
  it("drops the button's own verdict once the row's stored verdict changes (X after 관련 있음)", () => {
    const { result, rerender } = renderHook(({ row }) => useRowVerdicts(target, row, "k1"), {
      initialProps: { row: rowWith(null) },
    });
    act(() => result.current.markApplied("k1", "relevant"));
    expect(result.current.isPressed("relevant")).toBe(true);

    rerender({ row: rowWith("excluded") });
    expect(result.current.isPressed("relevant")).toBe(false);
    expect(result.current.isPressed("excluded")).toBe(true);
  });
});
