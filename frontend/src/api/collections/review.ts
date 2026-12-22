import { getReviewMap } from "../caseDb";
import { api } from "../client";
import { asRows, enc, now, type RawPage, type RawRow } from "./page";

/**
 * Review board = the run's case-DB review marks (GET /review-map, canonical store)
 * followed by any case.json bookmarks (fallback store when no case DB could be
 * created). Whole collection, client paged. Rows carry `_store`.
 */
/**
 * A case-DB mark that no longer says anything: a toggled-off status (`unreviewed`, or empty)
 * with no tags, note or report flag. The board (and its count) leaves it out.
 */
export function isClearedReviewMark(raw: RawRow): boolean {
  const status = typeof raw.status === "string" ? raw.status.trim() : "";
  if (status && status !== "unreviewed") return false;
  if (raw.include_in_report === true) return false;
  if (Array.isArray(raw.tags) && raw.tags.some((tag) => String(tag ?? "").trim())) return false;
  return !(typeof raw.note === "string" && raw.note.trim());
}

// WHY: A shared file or hash cannot establish row identity. Deduplicate only tags at the same run-output address and preserve the legacy note and verdict.
function reviewAddress(row: RawRow) {
  const ref = row.reference as RawRow | undefined;
  const snapshot = row.snapshot as RawRow | undefined;
  const collection = ref?.command ?? row.collection;
  const kind =
    ref && collection === "artifacts"
      ? /(?:^|[/\\])(?:rapidtriage-)?artifacts[-_]([a-zA-Z0-9_-]+)\.json$/.exec(String(ref.file))?.[1]
      : row.kind;
  const pointer = ref?.pointer ?? row.locator;
  const path = snapshot?.path ?? row.path;
  return collection && (collection !== "artifacts" || kind) && pointer && path
    ? JSON.stringify([collection, kind || "", pointer, path])
    : "";
}

export async function fetchReviewRows(runId: string, signal?: AbortSignal, report = false): Promise<RawPage> {
  const started = now();
  const [map, casePayload] = await Promise.all([
    getReviewMap(runId, signal, report),
    api<{ exists?: boolean; case?: { bookmarks?: unknown } | null }>(`/api/runs/${enc(runId)}/case`, {
      signal,
    }),
  ]);
  if (map.truncated) throw new Error("검토 표시 50,000건 초과 · 일부만 내보낼 수 없습니다.");
  const marks = asRows(map.marks).filter((row) => !isClearedReviewMark(row));
  const tags = new Map(marks.map((row) => [reviewAddress(row), Array.isArray(row.tags) ? row.tags : []]));
  const rows = [
    ...marks.map((row) => ({ ...row, _store: "case-db" })),
    ...asRows(casePayload.case?.bookmarks).map((row) => {
      const address = reviewAddress(row);
      const current = address ? tags.get(address) : undefined;
      return {
        ...row,
        _store: "bookmarks",
        tags: current && Array.isArray(row.tags) ? row.tags.filter((t) => !current.includes(t)) : row.tags,
      };
    }),
  ];
  return {
    rows,
    total: rows.length,
    offset: 0,
    backend: "case-db",
    truncated: false,
    elapsedMs: Math.round(now() - started),
  };
}

// ---- review / bookmark / extract actions ---------------------------------

export interface CaseDbHandle {
  database: string;
  case_id: string;
}

/** POST /api/runs/{id}/case-db/ensure — the run's canonical case DB (created/imported once). */
export function ensureCaseDb(runId: string): Promise<CaseDbHandle> {
  return api<CaseDbHandle>(`/api/runs/${enc(runId)}/case-db/ensure`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export interface ReviewMarkBody {
  status?: string;
  verification_status?: string;
  include_in_report?: boolean;
  /** Replaces the row's tags. */
  tags?: string[];
  /** Merged into the row's existing tags (server side). */
  add_tags?: string[];
  note?: string;
  /** Review author (AXIOM E3); overrides the "web-ui" default below. */
  reviewer?: string;
}

/** A case-db row, or a run-output locator the server resolves against `run_id`. Either may carry
 * `expected_version`: the version of the mark the examiner saw (0 = no mark); a changed mark is a 409 (F14).
 * A Z write also carries `undo_of_version` (the verdict version it undoes): the history records an undo. */
export type ReviewBatchTarget =
  | { target_type: string; target_id: string; expected_version?: number; undo_of_version?: number }
  | {
      collection: string;
      kind?: string;
      locator: string;
      expected_version?: number;
      undo_of_version?: number;
    };

/** `POST /api/case-db/review-batch` answer: with `run_id`, `targets[i]` (resolved, locator kept) stored `marks[i]`;
 * each mark carries its new `version` and the `previous_version` it replaced. */
export interface ReviewBatchAnswer {
  updated_count?: number;
  targets?: Array<Record<string, unknown>>;
  marks?: RawRow[];
}

export function postReviewBatch(
  handle: CaseDbHandle,
  targets: ReviewBatchTarget[],
  mark: ReviewMarkBody,
  runId?: string,
): Promise<ReviewBatchAnswer> {
  return api("/api/case-db/review-batch", {
    method: "POST",
    body: JSON.stringify({
      database: handle.database,
      case_id: handle.case_id,
      ...(runId ? { run_id: runId } : {}),
      targets,
      reviewer: "web-ui",
      ...mark,
    }),
  });
}

export interface BookmarkBody {
  /** Output alias: files | docs | timeline | indicators | artifacts:<kind>. */
  source: string;
  /** JSON pointer inside that output, e.g. /candidates/894. */
  pointer: string;
  tags?: string[];
  note?: string;
  review_status?: string;
  include_in_report?: boolean;
}

export function postBookmark(runId: string, body: BookmarkBody): Promise<unknown> {
  return api(`/api/runs/${enc(runId)}/bookmarks`, { method: "POST", body: JSON.stringify(body) });
}
