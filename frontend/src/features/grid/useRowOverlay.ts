import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { CollectionId, GridRow } from "../../contracts/collection";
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

/** An optimistic patch lasts until the run or the stored review state (on the board: any page) changes. */
function stillApplies(
  entry: OverlayEntry,
  runId: string | null,
  reviewMap: ReviewMap | undefined,
  collectionId: CollectionId,
  signature: string,
): boolean {
  return (
    entry.runId === runId &&
    entry.baseReviewMap === reviewMap &&
    !(collectionId === "review" && entry.baseSignature !== signature)
  );
}

/** Optimistic row patches (review marks) laid over the loaded rows. */
export function useRowOverlay(
  runId: string | null,
  reviewMap: ReviewMap | undefined,
  collectionId: CollectionId,
  /** Tracks every page update of the listing. */
  signature: string,
) {
  const [overlayEntries, setOverlayEntries] = useState<OverlayEntry[]>([]);
  const overlayContextRef = useRef({ runId, reviewMap, signature });
  overlayContextRef.current = { runId, reviewMap, signature };
  const overlay = useMemo(() => {
    const active = overlayEntries.filter((entry) =>
      stillApplies(entry, runId, reviewMap, collectionId, signature),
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
  }, [overlayEntries, runId, reviewMap, collectionId, signature]);
  useEffect(() => {
    setOverlayEntries((prev) => {
      if (prev.length === 0) return prev;
      const kept = prev.filter((entry) => stillApplies(entry, runId, reviewMap, collectionId, signature));
      return kept.length === prev.length ? prev : kept;
    });
  }, [runId, reviewMap, collectionId, signature]);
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
