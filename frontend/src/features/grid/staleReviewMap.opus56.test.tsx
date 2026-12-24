import { act, renderHook } from "@testing-library/react";
import { expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { duringMarkWrite } from "../review/markVersions";
import { buildReviewMap, type ReviewMap } from "./reviewMap";
import { useRowOverlay } from "./useRowOverlay";

it("a verdict being written outlives a review map read before it, and yields to the one read after", async () => {
  const row = { rowKey: "a", reviewStatus: "needs-review", fields: {}, tags: [] } as unknown as GridRow;
  const { result, rerender } = renderHook(
    ({ map }: { map: ReviewMap }) => useRowOverlay("run", map, "files", "s"),
    { initialProps: { map: buildReviewMap([], true) } },
  );
  const status = () => result.current.applyOverlay(row).reviewStatus;
  let store!: () => void;
  const written = duringMarkWrite(
    new Promise<void>((resolve) => {
      store = resolve;
    }),
  );
  act(() => {
    result.current.patchRows(["a"], (current) => ({ ...current, reviewStatus: "relevant" }));
  });
  const stale = buildReviewMap([], true);
  rerender({ map: stale });
  expect(status()).toBe("relevant");
  store();
  await written;
  rerender({ map: stale });
  expect(status()).toBe("relevant");
  rerender({ map: buildReviewMap([], true) });
  expect(status()).toBe("needs-review");
});
