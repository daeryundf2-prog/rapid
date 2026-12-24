import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { CollectionId, GridRow } from "../../contracts/collection";
import { marksBeingWritten } from "../review/markVersions";
import type { ReviewMap } from "./reviewMap";

interface OverlayEntry {
  id: symbol;
  runId: string | null;
  keys: ReadonlySet<string>;
  patch: (row: GridRow) => GridRow;
  baseReviewMap: ReviewMap | undefined;
  baseSignature: string;
}

const EMPTY_OVERLAY: ReadonlyMap<string, (row: GridRow) => GridRow> = new Map();

/**
 * WHY: a review map that arrives while a mark is being written was read before that write; dropping the
 * optimistic verdict for it put rows the examiner had already judged back into the list. The write's own
 * reload follows and replaces the entry.
 */
function stillApplies(
  entry: OverlayEntry,
  runId: string | null,
  reviewMap: ReviewMap | undefined,
  collectionId: CollectionId,
  signature: string,
  writing: boolean,
): boolean {
  return (
    entry.runId === runId &&
    (writing ||
      (entry.baseReviewMap === reviewMap &&
        !(collectionId === "review" && entry.baseSignature !== signature)))
  );
}

export function useRowOverlay(
  runId: string | null,
  reviewMap: ReviewMap | undefined,
  collectionId: CollectionId,
  signature: string,
) {
  const [overlayEntries, setOverlayEntries] = useState<OverlayEntry[]>([]);
  const overlayContextRef = useRef({ runId, reviewMap, signature });
  overlayContextRef.current = { runId, reviewMap, signature };
  const writing = marksBeingWritten();
  const overlay = useMemo(() => {
    const active = overlayEntries.filter((entry) =>
      stillApplies(entry, runId, reviewMap, collectionId, signature, writing),
    );
    if (active.length === 0) return EMPTY_OVERLAY;
    const map = new Map<string, (row: GridRow) => GridRow>();
    for (const entry of active) {
      for (const key of entry.keys) {
        const before = map.get(key);
        map.set(key, before ? (row) => entry.patch(before(row)) : entry.patch);
      }
    }
    return map;
  }, [overlayEntries, runId, reviewMap, collectionId, signature, writing]);
  useEffect(() => {
    setOverlayEntries((prev) => {
      const kept = prev.filter((entry) =>
        stillApplies(entry, runId, reviewMap, collectionId, signature, writing),
      );
      const moved = kept.some(
        (entry) => entry.baseReviewMap !== reviewMap || entry.baseSignature !== signature,
      );
      if (moved)
        return kept.map((entry) => ({ ...entry, baseReviewMap: reviewMap, baseSignature: signature }));
      return kept.length === prev.length ? prev : kept;
    });
  }, [runId, reviewMap, collectionId, signature, writing]);
  // Patched rows are memoised per (base row, patch) so row identity is stable across renders.
  const patched = useMemo(() => new WeakMap<GridRow, { fn: (row: GridRow) => GridRow; out: GridRow }>(), []);
  const applyOverlay = useCallback(
    (row: GridRow): GridRow => {
      const fn = overlay.get(row.rowKey);
      if (!fn) return row;
      const hit = patched.get(row);
      if (hit && hit.fn === fn) return hit.out;
      const out = fn(row);
      patched.set(row, { fn, out });
      return out;
    },
    [overlay, patched],
  );

  const patchRows = useCallback((keys: string[], patch: (row: GridRow) => GridRow) => {
    const id = Symbol("overlay");
    const ctx = overlayContextRef.current;
    const entry: OverlayEntry = {
      id,
      runId: ctx.runId,
      keys: new Set(keys),
      patch,
      baseReviewMap: ctx.reviewMap,
      baseSignature: ctx.signature,
    };
    setOverlayEntries((prev) => [...prev, entry]);
    return () => setOverlayEntries((prev) => prev.filter((item) => item.id !== id));
  }, []);
  const clearOverlay = () => setOverlayEntries([]);
  return { overlay, applyOverlay, patchRows, clearOverlay };
}
