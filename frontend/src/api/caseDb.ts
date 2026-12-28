import { api } from "./client";
import { outputsReader } from "./outputsId";

/** `GET /api/runs/{id}/review-counts` (read-only; never creates the case DB). */
export interface ReviewCounts {
  run_id: string;
  database: string;
  case_id: string;
  exists: boolean;
  by_status: Record<string, number>;
  include_in_report: number;
  case_json: { bookmarks: number; include_in_report: number };
  report_candidates: number;
  other_cases?: { case_id: string; marks: number; notes: number; same_run: boolean }[];
}

export function getReviewCounts(runId: string): Promise<ReviewCounts> {
  return api<ReviewCounts>(`/api/runs/${encodeURIComponent(runId)}/review-counts`);
}

export interface EnsureCaseDbResult {
  database: string;
  case_id: string;
  imported?: boolean;
  outputs_id?: string;
  import_result?: { review_marks?: { linked: number; not_linked: unknown[] } };
}

/** `POST /api/runs/{id}/case-db/ensure` — imports the run into its default case DB once. */
export async function ensureCaseDb(runId: string): Promise<EnsureCaseDbResult> {
  const read = outputsReader(runId);
  const result = await api<EnsureCaseDbResult>(`/api/runs/${encodeURIComponent(runId)}/case-db/ensure`, {
    method: "POST",
    body: JSON.stringify({}),
  });
  read(result);
  return result;
}

export interface SavedSearch {
  name: string;
  keywords?: string[];
  limit?: number;
  sources?: string[];
  created_at?: string;
  [key: string]: unknown;
}

/** `POST /api/case-db/saved-searches/list` — `CaseDbSavedSearchListRequest`. */
export async function listSavedSearches(database: string, caseId: string): Promise<SavedSearch[]> {
  const payload = await api<{ saved_searches: SavedSearch[] }>("/api/case-db/saved-searches/list", {
    method: "POST",
    body: JSON.stringify({ database, case_id: caseId }),
  });
  return Array.isArray(payload.saved_searches) ? payload.saved_searches : [];
}

/** `POST /api/case-db/saved-searches` — `CaseDbSavedSearchRequest`. */
export function saveSearch(body: {
  database: string;
  case_id: string;
  name: string;
  keywords: string[];
  limit?: number;
  sources?: string[];
  created_by?: string;
}): Promise<unknown> {
  return api("/api/case-db/saved-searches", { method: "POST", body: JSON.stringify(body) });
}

/** WHY: evidence: a decision on earlier results that is not proven to be on the present evidence, and the row at its place now. */
export interface EarlierDecision {
  id: string;
  source: "mark" | "memo" | "bookmark" | "original";
  reason: string;
  title: string;
  path: string;
  status: string;
  tags: string[];
  note: string;
  memos?: string[];
  include_in_report: boolean;
  row_now: { collection: string; kind: string; locator: string } | null;
  why_no_row: string;
}

export interface EarlierDecisionList {
  outputs_id: string;
  total: number;
  in_report: number;
  by_reason: { reason: string; count: number }[];
  entries: EarlierDecision[];
}

export function getEarlierDecisions(runId: string, signal?: AbortSignal): Promise<EarlierDecisionList> {
  return api<EarlierDecisionList>(`/api/runs/${encodeURIComponent(runId)}/earlier-decisions`, { signal });
}

export function answerEarlierDecision(
  runId: string,
  answer: "confirm" | "set-aside",
  id: string,
  outputsId: string,
): Promise<{ answered: number; refused: { id: string; reason: string }[] }> {
  return api(`/api/runs/${encodeURIComponent(runId)}/earlier-decisions`, {
    method: "POST",
    body: JSON.stringify({ answer, ids: [id], outputs_id: outputsId }),
  });
}

/** One case-DB review mark with its run-output locator (`GET /api/runs/{id}/review-map`). */
export interface ReviewMapMark {
  citation_id: string;
  target_type: string;
  target_id: string;
  status: string;
  tags: string[];
  note: string;
  include_in_report: boolean;
  /** When anyone last changed any field of the mark. */
  updated_at: string;
  /** Who last changed any field (server value; "" / "web-ui" / "local-user" = 이름 없음) and when it was made (F13). */
  reviewer?: string;
  created_at?: string;
  /** Who set the current verdict (status) and when; "" when the mark has none (P2-1). */
  status_by?: string;
  status_at?: string;
  /** Times the mark changed (its history versions). */
  change_count?: number;
  /** The current verdict was set by Z: the verdict version it cancelled and that version's reviewer, the
   * verdict it put back (`restored_version` null = no verdict before) with its reviewer and time, and who pressed Z. */
  undo_of?: {
    undone_version: number;
    undone_reviewer: string;
    restored_version?: number | null;
    restored_reviewer?: string;
    restored_at?: string;
    actor?: string;
  };
  /** The mark's version token: a write sends it back as `expected_version` (F14). */
  version?: number;
  /** File targets: the copy's modification time (a file has no event time). */
  file_modified_at?: string;
  /** Grid collection + artifact kind + locator; empty when the row has no run-output locator. */
  collection: string;
  kind: string;
  locator: string;
  results_locator?: string;
  /** Source row's display label (analysis rows: the row title), when the server knows it. */
  label?: string;
  title?: string;
  path?: string;
  preview?: string;
  timestamp?: string;
  target_kind?: string;
}

/** Where a mark lives and its version token: what the console needs to send `expected_version`. */
export type MarkVersionEntry = Pick<
  ReviewMapMark,
  "target_type" | "target_id" | "version" | "collection" | "kind" | "locator" | "results_locator"
>;

export interface ReviewMapPayload {
  run_id: string;
  database: string;
  case_id: string;
  exists: boolean;
  marks: ReviewMapMark[];
  truncated: boolean;
  /** Marks the board leaves out (cleared, or only an assignment) with their version tokens: every
   * write advanced them, so a write to such a row still expects the version it saw (audit #6/#8). */
  hidden?: MarkVersionEntry[];
  hidden_truncated?: boolean;
  outputs_id?: string;
  /** WHY: `false` means the case DB may hold other evidence records than the result files; `case-db/ensure` settles it. */
  outputs_confirmed?: boolean;
}

/** Read-only; never creates the case DB. */
export async function getReviewMap(
  runId: string,
  signal?: AbortSignal,
  report = false,
): Promise<ReviewMapPayload> {
  const read = outputsReader(runId);
  const query = report ? "limit=50000&report=1" : "limit=50000";
  const map = await api<ReviewMapPayload & { error?: string }>(
    `/api/runs/${encodeURIComponent(runId)}/review-map?${query}`,
    { signal },
  );
  if (map.error || (map.run_id && map.run_id !== runId)) throw new Error("검토 목록을 확인할 수 없습니다.");
  read(map);
  return map;
}

/** One write to a mark after the version the console sent: who, when, which fields (review P3-4). */
export interface ConflictChange {
  version: number;
  actor: string;
  changed_at: string;
  /** `status` · `note` · `tags` · `include_in_report` … (never `reviewer`). */
  fields: string[];
}

/** The stored mark a 409 `review-conflict` reports (F14). */
export interface ConflictMark {
  /** false: no mark (never made, or cleared). */
  exists: boolean;
  status: string;
  include_in_report: boolean;
  note: string;
  tags: string[];
  /** Who last changed any field, and when (also set for a cleared mark). */
  reviewer: string;
  updated_at: string;
  /** Who set the current verdict and when ("" when none). */
  status_by: string;
  status_at: string;
  /** Its version token: send it as `expected_version` to overwrite it (0 for no mark). */
  version: number;
  /** The writes since the version the console sent, newest first. */
  changes: ConflictChange[];
}

/** One target of a refused write: its mark changed after the console read it; nothing was written. */
export interface ReviewConflict {
  target_type: string;
  target_id: string;
  /** The version the refused write expected (absent when it sent none). */
  expected_version?: number;
  /** Run-output locator of a located target (echoed back so the console finds its row). */
  collection?: string;
  kind?: string;
  locator?: string;
  current: ConflictMark;
}

function isRecordLike(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The conflicts of a 409 `{code:"review-conflict", conflicts}` detail; null for any other error. */
export function reviewConflictsOf(detail: unknown): ReviewConflict[] | null {
  if (!isRecordLike(detail) || detail.code !== "review-conflict" || !Array.isArray(detail.conflicts))
    return null;
  const text = (value: unknown) => (typeof value === "string" ? value : "");
  const count = (value: unknown) => (typeof value === "number" && Number.isInteger(value) ? value : 0);
  return detail.conflicts.filter(isRecordLike).map((raw) => {
    const current = isRecordLike(raw.current) ? raw.current : {};
    const changes = Array.isArray(current.changes) ? current.changes.filter(isRecordLike) : [];
    return {
      target_type: text(raw.target_type),
      target_id: text(raw.target_id),
      ...(typeof raw.expected_version === "number" ? { expected_version: raw.expected_version } : {}),
      ...(typeof raw.collection === "string" ? { collection: raw.collection } : {}),
      ...(typeof raw.kind === "string" ? { kind: raw.kind } : {}),
      ...(typeof raw.locator === "string" ? { locator: raw.locator } : {}),
      current: {
        exists: current.exists === true,
        status: text(current.status) || "unreviewed",
        include_in_report: current.include_in_report === true,
        note: text(current.note),
        tags: Array.isArray(current.tags) ? current.tags.map(String) : [],
        reviewer: text(current.reviewer),
        updated_at: text(current.updated_at),
        status_by: text(current.status_by),
        status_at: text(current.status_at),
        version: count(current.version),
        changes: changes.map((change) => ({
          version: count(change.version),
          actor: text(change.actor),
          changed_at: text(change.changed_at),
          fields: Array.isArray(change.fields) ? change.fields.map(String) : [],
        })),
      },
    };
  });
}
