import { useEffect, useRef } from "react";
import type { GridRow } from "../../contracts/collection";
import { rowFocusTarget } from "../grid/gridCommands";
import type { CollectionQueryResult } from "../grid/useCollectionQuery";
import { registerRowSource } from "../review/rowSource";

interface ThumbRowSource {
  selectedRows: GridRow[];
  patchRows: CollectionQueryResult["patchRows"];
  refetch: () => void;
  sorted: GridRow[];
  activeIndex: number;
  canLoadMore: boolean;
  select: (keys: string[]) => void;
  moveTo: (index: number, domFocus: boolean) => void;
}

export function useThumbRowSource(source: ThumbRowSource): void {
  const sourceRef = useRef(source);
  sourceRef.current = source;
  useEffect(
    () =>
      registerRowSource({
        getSelectedRows: () => sourceRef.current.selectedRows,
        getFocusedRow: () => sourceRef.current.sorted[sourceRef.current.activeIndex],
        patchRows: (keys, patch) => sourceRef.current.patchRows(keys, patch),
        refetch: () => sourceRef.current.refetch(),
        moveFocus: (request) => {
          const { sorted: rows, activeIndex: from, moveTo, canLoadMore } = sourceRef.current;
          const target = rowFocusTarget(request, from, rows.length, (i) => rows[i]);
          if (target === "end") return canLoadMore ? "unloaded" : "end";
          if (target === "unloaded") return target;
          moveTo(target, request.domFocus);
          return "moved";
        },
        // A judged selection is done: the verdict flow clears (or trims) it before moving on, so
        // the next R / X acts on the picture on screen, not the batch just judged.
        clearSelection: () => sourceRef.current.select([]),
        setSelection: (keys) => sourceRef.current.select(keys),
        isShown: (key) => sourceRef.current.sorted.some((row) => row.rowKey === key),
      }),
    [],
  );
}
