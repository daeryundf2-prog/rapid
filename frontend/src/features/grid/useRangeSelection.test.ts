import type { Virtualizer } from "@tanstack/react-virtual";
import { act, renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type * as A11y from "../../a11y";
import { announce } from "../../a11y";
import type { GridRow } from "../../contracts/collection";
import { useGridLocalStore } from "./adapter";
import { resetGridStore } from "./testSupport";
import type { CollectionQueryResult } from "./useCollectionQuery";
import { usePendingRange, useRangeSelection } from "./useRangeSelection";

vi.mock("../../a11y", async (importOriginal) => ({
  ...(await importOriginal<typeof A11y>()),
  announce: vi.fn(),
}));

beforeEach(() => {
  resetGridStore();
  vi.mocked(announce).mockClear();
});

function renderRange(rowCount: number, loaded: (index: number) => boolean) {
  const ensureRange = vi.fn();
  const rows = new Map<number, GridRow>();
  const getDisplayRow = (index: number) => {
    if (index < 0 || index >= rowCount || !loaded(index)) return undefined;
    let row = rows.get(index);
    if (!row) {
      row = { rowKey: `files:/candidates/${index}` } as GridRow;
      rows.set(index, row);
    }
    return row;
  };
  // WHY: DataGrid memoizes every input the hook keeps in effect dependencies, so each is created once here; a new selectRaw per render re-ran the effect that loads pending evidence pages forever (each write re-rendered with a new function).
  const cq = { ensureRange, error: null } as unknown as CollectionQueryResult;
  const selectRaw = (keys: string[]) => useGridLocalStore.getState().select(keys);
  const refs = {
    anchorRef: { current: null },
    focusIdxRef: { current: 0 },
    userNavigated: { current: false },
    wantDomFocus: { current: false },
  };
  const setFocusIdx = () => {};
  const publishNow = () => {};
  const virtualizer = { scrollToIndex: () => {} } as unknown as Virtualizer<HTMLDivElement, Element>;
  const hook = renderHook(() => {
    const { pendingRange, cancelRange } = usePendingRange();
    const range = useRangeSelection({
      cq,
      selectRaw,
      selectedKeys: useGridLocalStore((state) => state.selectedKeys),
      pendingRange,
      cancelRange,
      ...refs,
      displayCount: rowCount,
      compactMode: false,
      getDisplayRow,
      setFocusIdx,
      publishNow,
      virtualizer,
    });
    return { ...range, pendingRange };
  });
  return { ...hook, ensureRange };
}

describe("extendRange", () => {
  it("selects a whole span of loaded rows past the load cap, without a cap announcement", () => {
    const { result, ensureRange } = renderRange(6000, () => true);
    act(() => result.current.extendRange(0, 5999));
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(6000);
    expect(useGridLocalStore.getState().selectedKeys.has("files:/candidates/5999")).toBe(true);
    expect(result.current.pendingRange.current).toBeNull();
    expect(ensureRange).not.toHaveBeenCalled();
    expect(announce).not.toHaveBeenCalled();
  });

  it("still caps a span whose unloaded rows exceed the cap", () => {
    const { result } = renderRange(6000, (index) => index < 250);
    act(() => result.current.extendRange(0, 5999));
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(250);
    expect(result.current.pendingRange.current?.target).toBe(4999);
    expect(announce).toHaveBeenCalledWith("범위가 커서 5,000행까지 불러와 선택합니다", expect.anything());
  });
});
