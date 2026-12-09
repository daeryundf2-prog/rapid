import { useQuery } from "@tanstack/react-query";
import { getReviewCounts, listSavedSearches } from "../../api/caseDb";
import { ApiError, api } from "../../api/client";
import { getCaseNotes, getRunBriefing, getRunDashboard } from "../../api/dashboard";
import {
  getRunIssues,
  getRunSummary,
  getRunTree,
  LIVE_TREE_STATUSES,
  normalizeRunStatus,
  type RunJob,
} from "../../api/runs";
import { ACTIVE_POLL_MS } from "../../api/runsProgress";
import { isRunActive } from "../../state/slices/runs";
import type { ProgressLike } from "./model";

export interface ProviderProgress {
  status?: string;
  duration_ms?: number | null;
  artifact_count?: number | null;
}

export interface RunProgressFull extends ProgressLike {
  providers?: Record<string, ProviderProgress>;
  completed_count?: number;
  total_count?: number;
  error_count?: number;
  error?: { stage?: string; message?: string; code?: string } | null;
}

export type RunDetail = RunJob & { progress?: RunProgressFull | null };

const enc = encodeURIComponent;

/** Every query behind the dashboard; keys are shared with the tree (summary/tree/review/dashboard). */
export function useDashboardData(runId: string) {
  const detail = useQuery({
    queryKey: ["run-detail", runId],
    queryFn: () => api<RunDetail>(`/api/runs/${enc(runId)}`),
    refetchInterval: (q) => (isRunActive(q.state.data) ? ACTIVE_POLL_MS : false),
  });
  const status = normalizeRunStatus(detail.data?.status);
  const completed = status === "completed";
  // R4 V1: a run without a summary (running / interrupted / cancelled before the report) still
  // has a live tree of its finished providers; the summary stays completed-only.
  const treeReadable = completed || LIVE_TREE_STATUSES.has(status);
  const summary = useQuery({
    queryKey: ["run-summary", runId],
    queryFn: () => getRunSummary(runId),
    enabled: completed,
    retry: (count, error) => count < 1 && !(error instanceof ApiError && error.status === 409),
  });
  const tree = useQuery({
    queryKey: ["run-tree", runId],
    queryFn: () => getRunTree(runId),
    enabled: treeReadable,
    retry: false,
  });
  const review = useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId),
    enabled: completed,
    retry: false,
  });
  const database = review.data?.exists ? review.data.database : null;
  const caseId = review.data?.case_id ?? null;
  const saved = useQuery({
    queryKey: ["saved-searches", runId, database],
    queryFn: () => listSavedSearches(database as string, caseId as string),
    enabled: Boolean(database && caseId),
    retry: false,
  });
  const dashboard = useQuery({
    queryKey: ["run-dashboard", runId],
    queryFn: () => getRunDashboard(runId),
    retry: false,
    // Re-read once the run completes (partitions / exports appear then).
    refetchInterval: () => (isRunActive(detail.data) ? ACTIVE_POLL_MS : false),
  });
  const notes = useQuery({
    queryKey: ["case-notes", runId],
    queryFn: () => getCaseNotes(runId),
    retry: false,
  });
  const issues = useQuery({
    queryKey: ["run-issues", runId],
    queryFn: () => getRunIssues(runId),
    enabled: completed,
    retry: false,
  });
  const briefing = useQuery({
    queryKey: ["run-briefing", runId],
    queryFn: () => getRunBriefing(runId),
    enabled: completed,
    retry: false,
  });
  return { detail, completed, summary, tree, review, saved, dashboard, notes, issues, briefing };
}

export type DashboardData = ReturnType<typeof useDashboardData>;
