import type { Virtualizer } from "@tanstack/react-virtual";
import { type Dispatch, type RefObject, type SetStateAction, useEffect, useState } from "react";
import type { CollectionRef, ServerSort } from "../../contracts/collection";
import type { RowRef } from "../../contracts/rowRef";
import { rowKeyOf } from "../../state/slices/selection";
import { indexFromRef } from "./gridUtils";
import type { CollectionDef } from "./types";
import { type CollectionQueryResult, SORT_POLL_MS } from "./useCollectionQuery";

/** A sorted deep link re-asks for the row's position while the index builds (1 s apart). */
const LOCATE_MAX_TRIES = 60;

export function useRowRestore({
  cq,
  def,
  runId,
  ref,
  rowRef,
  artifactKind,
  rowKindOfGrid,
  routeSort,
  serverPath,
  compactMode,
  restoredRow,
  setFocusIdx,
  virtualizer,
}: {
  cq: CollectionQueryResult;
  def: CollectionDef;
  runId: string | null;
  ref: CollectionRef;
  rowRef: RowRef | null;
  artifactKind: string | undefined;
  rowKindOfGrid: string | undefined;
  routeSort: ServerSort | undefined;
  serverPath: string | undefined;
  compactMode: boolean;
  restoredRow: RefObject<boolean>;
  setFocusIdx: Dispatch<SetStateAction<number>>;
  virtualizer: Virtualizer<HTMLDivElement, Element>;
}): void {
  const { ensureRange, isLoading, artifactKindStarts, loadedRows } = cq;
  const allKinds = ref.id === "artifacts" && !ref.kind;
  // Server-sorted deep link: the locator is the JSONL record_index, not the display position;
  // ask the server where that record sits in the sorted order (`locate=` → `sort.position`).
  const sortReady = cq.sortState?.status === "ready";
  const locateTarget =
    routeSort && artifactKind && rowRef?.collection === ref.id && rowRef.kind === rowKindOfGrid
      ? indexFromRef(rowRef)
      : null;
  // With a server path filter the sorted position of a record is not a page position: no locate.
  const locateKey =
    locateTarget !== null && routeSort && !serverPath
      ? `${runId}|${rowKindOfGrid}|${routeSort.key}:${routeSort.order}|${locateTarget}`
      : null;
  const [located, setLocated] = useState<{ key: string; position: number | null } | null>(null);
  const locateRow = def.locate;
  // biome-ignore lint/correctness/useExhaustiveDependencies: `ref` is identified by locateKey
  useEffect(() => {
    if (!locateKey || !sortReady || restoredRow.current || !runId || !artifactKind || !routeSort) return;
    if (locateTarget === null || located?.key === locateKey || !locateRow) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const attempt = (n: number) => {
      locateRow(runId, ref, routeSort, locateTarget, controller.signal)
        .then((result) => {
          if (controller.signal.aborted) return;
          // The index may be rebuilding (evicted, restarted server): ask again, bounded.
          if (result.status === "building" && n < LOCATE_MAX_TRIES) {
            timer = setTimeout(() => attempt(n + 1), SORT_POLL_MS);
            return;
          }
          setLocated({ key: locateKey, position: result.position });
        })
        .catch(() => {
          if (!controller.signal.aborted) setLocated({ key: locateKey, position: null });
        });
    };
    attempt(1);
    return () => {
      controller.abort();
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [locateKey, sortReady, runId, artifactKind, routeSort, locateTarget, located, locateRow]);

  // Deep link: restore `row=` (focus + scroll) once, resolving the server page from the locator.
  useEffect(() => {
    const target = rowRef;
    if (!target || restoredRow.current || compactMode) return;
    if (routeSort && serverPath) {
      // Sorted + path-filtered: neither the locator nor locate= gives a display position; row 0.
      restoredRow.current = true;
      return;
    }
    const targetKey = rowKeyOf(target);
    let idx: number | null;
    if (locateKey) {
      if (located?.key !== locateKey) return; // waiting for the sorted position
      idx = located.position;
    } else {
      idx = indexFromRef(target);
      if (idx !== null && allKinds) {
        // WHY: an artifact locator counts records of its own kind; this list concatenates the kinds.
        if (isLoading) return;
        const start = target.kind ? artifactKindStarts?.get(target.kind) : undefined;
        if (start !== undefined) idx += start;
        else {
          const loaded = loadedRows.findIndex((row) => row.rowKey === targetKey);
          idx = loaded < 0 ? null : loaded;
        }
      }
    }
    if (idx === null && routeSort) {
      if (isLoading) return;
      const loaded = loadedRows.findIndex((row) => row.rowKey === targetKey);
      if (loaded >= 0) idx = loaded;
    }
    if (idx === null) {
      restoredRow.current = true;
      return;
    }
    ensureRange(idx, idx);
    const row = cq.getRow(idx);
    if (row && rowKeyOf(row.ref) !== targetKey) {
      // Path-filtered (unsorted) pages: the locator index is not the display position; leave focus alone.
      restoredRow.current = true;
      return;
    }
    if (row) {
      restoredRow.current = true;
      setFocusIdx(idx);
      virtualizer.scrollToIndex(idx, { align: "center" });
    }
  }, [
    rowRef,
    compactMode,
    allKinds,
    isLoading,
    artifactKindStarts,
    loadedRows,
    ensureRange,
    cq.getRow,
    virtualizer,
    locateKey,
    located,
    routeSort,
    serverPath,
    setFocusIdx,
    restoredRow,
  ]);
}
