import { type Dispatch, type SetStateAction, useCallback, useEffect } from "react";
import { useGridLocalStore } from "./adapter";
import {
  fieldColumnId,
  readStoredFieldColumns,
  toggleFieldCol,
  writeStoredFieldColumns,
} from "./columns/fieldColumns";
import type { VisibilityState } from "./gridMetrics";

/** Keeps the promoted record-field columns in the URL and the kind's stored set; returns the toggle. */
export function useFieldColumnRoute({
  artifactKind,
  fieldScope,
  isAnalysis,
  cols,
  setCols,
  promotedCols,
  setVisibility,
}: {
  artifactKind: string | undefined;
  fieldScope: string | undefined;
  isAnalysis: boolean;
  cols: string[] | undefined;
  setCols: (cols: string[]) => void;
  promotedCols: string[];
  setVisibility: Dispatch<SetStateAction<VisibilityState>>;
}): (key: string, on: boolean) => void {
  // A shared link without `cols=` gets the kind's stored promoted columns written into the URL.
  useEffect(() => {
    if (!artifactKind || !fieldScope || isAnalysis || cols?.length) return;
    const stored = readStoredFieldColumns(fieldScope);
    // Only for the kind still on screen (a fast kind switch must not carry one kind's columns over).
    if (stored?.length && useGridLocalStore.getState().route.collection.kind === artifactKind)
      setCols(stored);
  }, [artifactKind, fieldScope, isAnalysis, cols, setCols]);
  return useCallback(
    (key: string, on: boolean) => {
      if (!fieldScope) return;
      const next = toggleFieldCol(promotedCols, key, on);
      writeStoredFieldColumns(fieldScope, next);
      setCols(next);
      // A column hidden earlier through the checkbox list comes back when promoted again.
      if (on) setVisibility((prev) => ({ ...prev, [fieldColumnId(key)]: true }));
    },
    [fieldScope, promotedCols, setCols, setVisibility],
  );
}
