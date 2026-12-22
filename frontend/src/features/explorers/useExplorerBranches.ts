import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { errorText } from "../viewer/useAsync";
import type { Branch, ExplorerChildPage, ExplorerTreeItem } from "./explorerTreeRows";

/** Pages loaded on their own to reveal a deep-linked item (then "더 보기" is left to the user). */
export const MAX_AUTO_PAGES = 5;

/** Branch state of the tree: which items are open, their pages, and the auto-paging to a deep link. */
export function useExplorerBranches({
  roots,
  loadChildren,
  selectedId,
  expandIds,
  resetKey,
}: {
  roots: ExplorerTreeItem[];
  loadChildren: (id: string, after: string | null, signal: AbortSignal) => Promise<ExplorerChildPage>;
  selectedId: string | null;
  expandIds: readonly string[] | undefined;
  resetKey: string;
}) {
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(() => new Set(expandIds ?? []));
  const [branches, setBranches] = useState<ReadonlyMap<string, Branch>>(() => new Map());
  const controllers = useRef(new Map<string, AbortController>());
  const loadRef = useRef(loadChildren);
  loadRef.current = loadChildren;
  const branchesRef = useRef(branches);
  branchesRef.current = branches;
  /** Bumped on every reset: a page that answers for an older generation is dropped. */
  const generation = useRef(0);
  /** Pages loaded on their own per parent (deep link); cleared on reset and on a new deep link. */
  const autoPages = useRef(new Map<string, number>());
  /** "더 보기" activated: focus the first newly added child of `parentId` once it is rendered. */
  const pendingMoreFocus = useRef<{ parentId: string; from: number } | null>(null);

  // Another run / scope: forget every branch (in-flight loads are aborted).
  // biome-ignore lint/correctness/useExhaustiveDependencies: resetKey is the trigger
  useEffect(() => {
    generation.current += 1;
    for (const controller of controllers.current.values()) controller.abort();
    controllers.current.clear();
    // Effects later in this pass read the ref: never resume an old run's cursor ("stalled").
    branchesRef.current = new Map();
    autoPages.current.clear();
    pendingMoreFocus.current = null;
    setBranches(new Map());
    setExpanded(new Set(expandIds ?? []));
  }, [resetKey]);

  useEffect(() => {
    const live = controllers.current;
    return () => {
      // An aborted branch stays "loading" without a controller: the load effect starts it again
      // when the tree mounts again (StrictMode, layout switches).
      for (const controller of live.values()) controller.abort();
      live.clear();
    };
  }, []);

  const load = useCallback((id: string, after: string | null) => {
    controllers.current.get(id)?.abort();
    const controller = new AbortController();
    controllers.current.set(id, controller);
    const gen = generation.current;
    setBranches((prev) => {
      const next = new Map(prev);
      const current = prev.get(id);
      next.set(id, {
        items: after ? (current?.items ?? []) : [],
        nextAfter: current?.nextAfter ?? null,
        total: current?.total ?? 0,
        status: "loading",
        paging: Boolean(after),
      });
      return next;
    });
    loadRef
      .current(id, after, controller.signal)
      .then((page) => {
        if (controller.signal.aborted || gen !== generation.current) return;
        setBranches((prev) => {
          const next = new Map(prev);
          const before = after ? (prev.get(id)?.items ?? []) : [];
          next.set(id, {
            items: [...before, ...page.items],
            nextAfter: page.nextAfter,
            total: page.total,
            status: "ready",
          });
          return next;
        });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted || gen !== generation.current) return;
        setBranches((prev) => {
          const next = new Map(prev);
          const current = prev.get(id);
          next.set(id, {
            items: current?.items ?? [],
            nextAfter: current?.nextAfter ?? null,
            total: current?.total ?? 0,
            status: "error",
            error: errorText(error),
          });
          return next;
        });
      })
      .finally(() => {
        if (controllers.current.get(id) === controller) controllers.current.delete(id);
      });
  }, []);

  // New ancestors to reveal (deep link / breadcrumb): expand them.
  const expandKey = (expandIds ?? []).join("\u0000");
  // biome-ignore lint/correctness/useExhaustiveDependencies: expandKey stands for expandIds
  useEffect(() => {
    if (!expandIds?.length) return;
    setExpanded((prev) => (expandIds.every((id) => prev.has(id)) ? prev : new Set([...prev, ...expandIds])));
  }, [expandKey]);

  // Every expanded item with children gets its first page.
  const allItems = useMemo(() => {
    const map = new Map<string, ExplorerTreeItem>();
    for (const item of roots) map.set(item.id, item);
    for (const branch of branches.values()) for (const item of branch.items) map.set(item.id, item);
    return map;
  }, [roots, branches]);
  useEffect(() => {
    for (const id of expanded) {
      const item = allItems.get(id);
      if (!item?.hasChildren) continue;
      const branch = branchesRef.current.get(id);
      const stalled = branch?.status === "loading" && !controllers.current.has(id);
      if (!branch || stalled) load(id, stalled && branch.items.length ? branch.nextAfter : null);
    }
  }, [expanded, allItems, load]);

  // A deep link past the first page of a level (`expandIds` is the ancestor chain, the selected
  // item its last child): page on in the parent until the next link of the chain is loaded.
  // A new deep link gets its own page budget.
  // biome-ignore lint/correctness/useExhaustiveDependencies: expandKey / selectedId are the trigger
  useEffect(() => {
    autoPages.current.clear();
  }, [expandKey, selectedId]);
  /** Parent whose level does not hold the next link of the deep-link chain (budget spent / end). */
  const [notFoundIn, setNotFoundIn] = useState<string | null>(null);
  useEffect(() => {
    const chain = [...(expandIds ?? []), ...(selectedId ? [selectedId] : [])];
    let missing: string | null = null;
    for (let i = 1; i < chain.length; i += 1) {
      const wanted = chain[i] as string;
      if (allItems.has(wanted)) continue;
      const parent = chain[i - 1] as string;
      const branch = branches.get(parent);
      const pages = autoPages.current.get(parent) ?? 0;
      if (branch?.status === "ready") {
        if (branch.nextAfter && pages < MAX_AUTO_PAGES) {
          autoPages.current.set(parent, pages + 1);
          load(parent, branch.nextAfter);
        } else missing = parent;
      }
      break;
    }
    setNotFoundIn(missing);
  }, [expandIds, selectedId, allItems, branches, load]);
  return { expanded, setExpanded, branches, notFoundIn, load, pendingMoreFocus };
}
