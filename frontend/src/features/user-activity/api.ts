/** WHY: client for the 사용자 행위 artifact-activity endpoints (model §3). */

import { api } from "../../api/client";
import type { UserActivityRow } from "../grid/columns/userActivityColumns";
import type { UnreadableOutput } from "./pagedRows";

const enc = encodeURIComponent;

export interface UserActivityCategory {
  id: string;
  label: string;
  count: number;
  direct_count: number;
  inferred_count: number;
  unknown_count?: number;
}

export interface UserActivitySummary {
  run_id: string;
  categories: UserActivityCategory[];
  unreadable_outputs?: UnreadableOutput[];
}

export interface UserActivityPage {
  run_id: string;
  total: number;
  rows: UserActivityRow[];
  unreadable_outputs?: UnreadableOutput[];
}

export function userActivitySummaryKey(runId: string | null) {
  return ["user-activity-summary", runId] as const;
}

export function fetchUserActivitySummary(runId: string, signal?: AbortSignal): Promise<UserActivitySummary> {
  return api<UserActivitySummary>(`/api/runs/${enc(runId)}/user-activity`, { signal });
}

export interface UserActivityRowsQuery {
  user?: string;
  action?: string;
  offset?: number;
  limit?: number;
}

export function fetchUserActivityRows(
  runId: string,
  query: UserActivityRowsQuery,
  signal?: AbortSignal,
): Promise<UserActivityPage> {
  const params = new URLSearchParams();
  if (query.user) params.set("user", query.user);
  if (query.action) params.set("action", query.action);
  params.set("offset", String(query.offset ?? 0));
  params.set("limit", String(query.limit ?? 250));
  return api<UserActivityPage>(`/api/runs/${enc(runId)}/user-activity/rows?${params.toString()}`, { signal });
}
