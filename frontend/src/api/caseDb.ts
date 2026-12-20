import { api } from "./client";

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
  /** WHY: the server's per-export cap (`REPORT_MAX_ITEMS`) comes in the same response schema as `report_candidates`. */
  report_max_items: number;
}

export function getReviewCounts(runId: string): Promise<ReviewCounts> {
  return api<ReviewCounts>(`/api/runs/${encodeURIComponent(runId)}/review-counts`);
}

/**
 * WHY: `GET /api/runs/{id}/report-summary` (read-only) returns the 보고 page's checklist tallies, the
 * export cap and the first included rows from one SQLite read. The preview rows have the review-map
 * mark and case.json bookmark schema; the tallies cover every mark, not only the previewed ones.
 */
export interface ReportSummary {
  run_id: string;
  case_id: string;
  exists: boolean;
  included: number;
  included_bookmarks: number;
  relevant_left_out: number;
  unnamed: number;
  unnamed_included: number;
  /** WHY: the 판정자 filter's counts: verdicts per person who set them (`""`: the stored name names nobody). */
  reviewers: Array<{ reviewer: string; count: number }>;
  max_items: number;
  preview: { marks: Record<string, unknown>[]; bookmarks: Record<string, unknown>[] };
}

export function getReportSummary(runId: string, signal?: AbortSignal): Promise<ReportSummary> {
  return api<ReportSummary>(`/api/runs/${encodeURIComponent(runId)}/report-summary`, { signal });
}

export interface EnsureCaseDbResult {
  database: string;
  case_id: string;
  imported: boolean;
}

/** `POST /api/runs/{id}/case-db/ensure` — imports the run into its default case DB once. */
export function ensureCaseDb(runId: string): Promise<EnsureCaseDbResult> {
  return api<EnsureCaseDbResult>(`/api/runs/${encodeURIComponent(runId)}/case-db/ensure`, {
    method: "POST",
    body: JSON.stringify({}),
  });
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
  /** WHY: the mark's version token: a write sends it back as `expected_version` (F14), so a stale verdict
   * write is refused. It is also how many times the mark changed: every write adds one history version. */
  version?: number;
  /** File targets: the copy's modification time (a file has no event time). */
  file_modified_at?: string;
  /** Grid collection + artifact kind + locator; empty when the row has no run-output locator. */
  collection: string;
  kind: string;
  locator: string;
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
  "target_type" | "target_id" | "version" | "collection" | "kind" | "locator"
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
}

/** WHY: one review-map page is at most this many verdict marks; a page of the 50,000-mark sample is ~4 MB. */
export const REVIEW_MAP_PAGE = 10_000;

type ReviewMapPage = ReviewMapPayload & { error?: string; next_after?: number | null };
type PagedMark = ReviewMapMark & { row_id?: number };

/** WHY: board order of verdict rows: last change newest first, then the newer row (`updated_at DESC, id DESC`). */
function boardOrder(a: PagedMark, b: PagedMark): number {
  if (a.updated_at !== b.updated_at) return a.updated_at < b.updated_at ? 1 : -1;
  return (b.row_id ?? 0) - (a.row_id ?? 0);
}

/**
 * WHY: read-only; never creates the case DB. Every verdict mark of the run, read in pages by row id
 * (`after`), so the map has no total cap and a mark rewritten between two pages is listed once. Each
 * page comes in board order; more than one page is merged back into board order.
 */
export async function getReviewMap(
  runId: string,
  signal?: AbortSignal,
  report = false,
): Promise<ReviewMapPayload> {
  let first: ReviewMapPage | null = null;
  const marks: PagedMark[] = [];
  const hidden: MarkVersionEntry[] = [];
  let after: number | null = 0;
  let pages = 0;
  while (after !== null) {
    const query = new URLSearchParams({ limit: String(REVIEW_MAP_PAGE), after: String(after) });
    if (report) query.set("report", "1");
    const page: ReviewMapPage = await api<ReviewMapPage>(
      `/api/runs/${encodeURIComponent(runId)}/review-map?${query}`,
      { signal },
    );
    if (page.error || (page.run_id && page.run_id !== runId))
      throw new Error("검토 목록을 확인할 수 없습니다.");
    first ??= page;
    for (const mark of page.marks ?? []) marks.push(mark);
    for (const entry of page.hidden ?? []) hidden.push(entry);
    const next: number | null = typeof page.next_after === "number" ? page.next_after : null;
    // WHY: a cursor that does not move would page forever; the verdict map is then not known in full.
    if (next !== null && next <= after) throw new Error("검토 목록을 확인할 수 없습니다.");
    after = next;
    pages += 1;
  }
  if (pages > 1) marks.sort(boardOrder);
  return { ...(first as ReviewMapPage), marks, hidden, truncated: false, hidden_truncated: false };
}

/** WHY: `POST /api/runs/{id}/report-include-relevant` answers how many verdict marks and case.json bookmarks it
 * put in, and the `action_id` its one-click undo names. */
export interface IncludeRelevantResult {
  updated_count: number;
  marks: number;
  bookmarks: number;
  action_id: string;
}

/**
 * WHY: '관련 있음 N건 보고서에 포함' is one server write: no verdict list is read or sent. `expectedCount` is
 * the N on the button; a different count at write time is a 409 `relevant-count-changed` and nothing is
 * written.
 */
export function includeRelevantInReport(
  runId: string,
  expectedCount: number,
  reviewer: string,
): Promise<IncludeRelevantResult> {
  return api<IncludeRelevantResult>(`/api/runs/${encodeURIComponent(runId)}/report-include-relevant`, {
    method: "POST",
    body: JSON.stringify({ expected_count: expectedCount, reviewer }),
  });
}

/**
 * WHY: takes back exactly the items one bulk include (`actionId`) put in. When any of them changed since
 * (or the undo already ran) the server answers 409 `bulk-action-changed` and nothing is written: no verdict
 * or report flag moves.
 */
export function undoIncludeRelevantInReport(
  runId: string,
  actionId: string,
  reviewer: string,
): Promise<IncludeRelevantResult> {
  return api<IncludeRelevantResult>(`/api/runs/${encodeURIComponent(runId)}/report-include-relevant/undo`, {
    method: "POST",
    body: JSON.stringify({ action_id: actionId, reviewer }),
  });
}

/** WHY: the run's newest '관련 있음 N건 보고서에 포함' verdict write while its one-click undo would still succeed. */
export interface LastIncludeRelevant {
  action: {
    action_id: string;
    /** WHY: the undo takes back this many items (verdict marks plus case.json bookmarks). */
    count: number;
    marks: number;
    bookmarks: number;
    created_at: string | null;
  } | null;
}

/**
 * WHY: the undo of the last bulk verdict include is offered after a reload or a visit to another page too, so its
 * `action_id` comes from the server, not from the page that made the write. `action` is null when there is
 * none, it was undone, or any of its items changed since (the undo would be refused).
 */
export function fetchLastIncludeRelevant(runId: string, signal?: AbortSignal): Promise<LastIncludeRelevant> {
  return api<LastIncludeRelevant>(`/api/runs/${encodeURIComponent(runId)}/report-include-relevant/last`, {
    signal,
  });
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
