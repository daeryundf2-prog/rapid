import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef } from "react";
import { getReviewCounts, listSavedSearches } from "../../api/caseDb";
import { getRunDashboard } from "../../api/dashboard";
import { getRunSummary, getRunTree, type RunTreeLive } from "../../api/runs";
import { focusGridWhenReady } from "../../commands/paneFocus";
import { useRunWithoutResults } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { useAnalyses } from "../analysis/store";
import { formatSearchQuery, useSearchState } from "../case/searchState";
import { useRunLive } from "./adapter";
import { buildTreeModel } from "./model";
import type { TreeModelNode } from "./model/types";

/** Queries of a run refetched once when it stops running (they poll only while it is active). */
export const RUN_FINISH_QUERY_KEYS = ["run-tree", "run-summary", "run-dashboard", "review-counts"] as const;

/**
 * Live data behind the tree. Counts refresh every 3 s while the run is active
 * (the run list itself comes from `useRunLive`, which S1 backs with its shared
 * progress store, so this adds no poller of its own for run state).
 */
export function useTreeData(runId: string | null) {
  const live = useRunLive(runId);
  const refetchInterval = live.active ? 3000 : false;
  const noResults = useRunWithoutResults(runId);
  const enabled = Boolean(runId) && !noResults;
  const summary = useQuery({
    queryKey: ["run-summary", runId],
    queryFn: () => getRunSummary(runId as string),
    enabled,
    retry: false,
    refetchInterval,
  });
  const tree = useQuery({
    queryKey: ["run-tree", runId],
    queryFn: () => getRunTree(runId as string),
    enabled,
    retry: false,
    refetchInterval,
  });
  const review = useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId as string),
    enabled,
    retry: false,
    refetchInterval,
  });
  // Shared with the 접수 dashboard (same query key): evidence source + partitions.
  const dashboard = useQuery({
    queryKey: ["run-dashboard", runId],
    queryFn: () => getRunDashboard(runId as string),
    enabled: Boolean(runId),
    retry: false,
    refetchInterval,
  });
  const database = review.data?.exists ? review.data.database : null;
  const caseId = review.data?.case_id ?? null;
  const saved = useQuery({
    queryKey: ["saved-searches", runId, database],
    queryFn: () => listSavedSearches(database as string, caseId as string),
    enabled: Boolean(database && caseId),
    retry: false,
  });
  const analyses = useAnalyses(runId);
  // Live run (R4 V1): a provider that finished since the last poll makes its kind readable; the
  // grid's artifact pages refetch (the tree itself refetches on its own interval).
  const queryClient = useQueryClient();
  const lastCompleted = useRef<{ runId: string | null; count: number | null }>({ runId, count: null });
  useEffect(() => {
    const before = lastCompleted.current;
    lastCompleted.current = { runId, count: live.completed };
    if (!runId || before.runId !== runId || before.count === null || live.completed === null) return;
    if (live.completed > before.count) {
      void queryClient.invalidateQueries({ queryKey: ["collection", runId, "artifacts"] });
    }
  }, [runId, live.completed, queryClient]);
  // The run just finished (active → idle): polling stops, so fetch the final summary, tree,
  // dashboard and review counts once instead of keeping the last mid-run snapshot.
  const wasActive = useRef<{ runId: string | null; active: boolean }>({ runId, active: live.active });
  useEffect(() => {
    const before = wasActive.current;
    wasActive.current = { runId, active: live.active };
    if (!runId || before.runId !== runId || !before.active || live.active) return;
    for (const key of RUN_FINISH_QUERY_KEYS) void queryClient.invalidateQueries({ queryKey: [key, runId] });
  }, [runId, live.active, queryClient]);
  const rawError = tree.error ?? summary.error ?? null;
  const error = rawError instanceof Error ? rawError : rawError ? new Error(String(rawError)) : null;
  const refetchTree = tree.refetch;
  const refetchSummary = summary.refetch;
  const refetch = useCallback(() => {
    void refetchTree();
    void refetchSummary();
  }, [refetchTree, refetchSummary]);
  return {
    live,
    // WHY: evidence tree: An unread list says nothing: the server tree's own states stand in.
    analyses:
      analyses.unavailable || analyses.loading || (analyses.error && analyses.analyses.length === 0)
        ? undefined
        : analyses.analyses,
    summary: summary.data,
    tree: tree.data,
    review: review.data,
    saved: saved.data,
    evidence: dashboard.data?.evidence_source,
    noResults,
    error,
    refetch,
    /** First load of the counts/tree (X18 loading card); false once either settles. */
    loading: enabled && summary.isPending && tree.isPending,
    /**
     * Every source of the hidden-family count (U-F7) answered (or failed): `/tree`, the run
     * summary and the analysis jobs — before that n would still move.
     */
    treeSettled: !enabled || (!tree.isPending && !summary.isPending && !analyses.loading),
  };
}

export function useTreeModel(runId: string | null): TreeModelNode[] {
  return useTreeState(runId).model;
}

/** Tree nodes plus the first-load flag (EvidenceTree shows a loading line, X18). */
export function useTreeState(runId: string | null): {
  model: TreeModelNode[];
  loading: boolean;
  treeSettled: boolean;
  error: Error | null;
  refetch: () => void;
  noResults: boolean;
  /** `/tree` `live` block while the run has no summary yet (R4 V1 LiveRunBanner). */
  liveTree: RunTreeLive | null;
} {
  const data = useTreeData(runId);
  const applySavedSearch = useSearchState((s) => s.applySaved);
  const model = useMemo(
    () =>
      buildTreeModel({
        summary: data.summary,
        tree: data.tree,
        review: data.review,
        saved: data.saved,
        live: data.live,
        evidence: data.evidence,
        analyses: data.analyses,
        onOpenSavedSearch: (search) => {
          if (!runId) return;
          applySavedSearch(search, runId);
          // WHY: evidence tree: The routed `q` is what the search list runs; the draft alone shows an empty list.
          useAppStore.getState().openCollection("search", {
            runId,
            q: formatSearchQuery((search.keywords ?? []).map(String)) || undefined,
          });
          focusGridWhenReady();
        },
      }),
    [
      data.summary,
      data.tree,
      data.review,
      data.saved,
      data.live,
      data.evidence,
      data.analyses,
      applySavedSearch,
      runId,
    ],
  );
  return {
    model,
    loading: data.loading,
    treeSettled: data.treeSettled,
    noResults: data.noResults,
    error: data.error,
    refetch: data.refetch,
    liveTree: data.tree?.live ?? null,
  };
}
