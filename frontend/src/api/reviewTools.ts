/**
 * Review tools API (AXIOM adoption E3, plan §3.3): case tags, tag batches with hash
 * propagation, histogram baselines, mark history, related media and the export context.
 * Server: rapidtriage/api/app/routes_review_tools.py.
 */

import { pathArgument } from "../contracts/evidenceText";
import { getProcessingSnapshot } from "./cases";
import { ApiError, api } from "./client";
import type { CaseDbHandle, ReviewBatchTarget } from "./collections";

const enc = encodeURIComponent;

/** The eight colour tokens (tokens.css `--tag-1` … `--tag-8`). */
export const TAG_COLOR_TOKENS = [
  "tag-1",
  "tag-2",
  "tag-3",
  "tag-4",
  "tag-5",
  "tag-6",
  "tag-7",
  "tag-8",
] as const;
export type TagColorToken = (typeof TAG_COLOR_TOKENS)[number];

export const TAG_COLOR_LABELS: Record<TagColorToken, string> = {
  "tag-1": "빨강",
  "tag-2": "주황",
  "tag-3": "초록",
  "tag-4": "청록",
  "tag-5": "파랑",
  "tag-6": "보라",
  "tag-7": "자주",
  "tag-8": "회갈색",
};

export interface CaseTag {
  id: number;
  case_id: string;
  name: string;
  /** "system": 북마크 · 우선순위 1–5 (name fixed, not deletable). */
  kind: "user" | "system";
  color_token: TagColorToken;
  shortcut: number | null;
  description: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
  deleted_by: string | null;
  /** Review marks carrying the tag. */
  count: number;
}

export interface CaseTagsPayload {
  case_id: string;
  /** False before the run has a case DB (no tags yet). */
  exists: boolean;
  tags: CaseTag[];
}

const caseUrl = (caseId: string, runId: string, suffix = "") =>
  `/api/cases/${enc(caseId)}/${suffix}${suffix.includes("?") ? "&" : "?"}run_id=${enc(runId)}`;

export function listCaseTags(runId: string, caseId: string, signal?: AbortSignal): Promise<CaseTagsPayload> {
  return api<CaseTagsPayload>(caseUrl(caseId, runId, "tags"), { signal });
}

export interface CaseTagInput {
  name: string;
  color_token: TagColorToken;
  shortcut: number | null;
  description: string;
}

export function createCaseTag(
  runId: string,
  caseId: string,
  body: CaseTagInput & { created_by?: string },
): Promise<{ tag: CaseTag }> {
  return api(caseUrl(caseId, runId, "tags"), { method: "POST", body: JSON.stringify(body) });
}

export function updateCaseTag(
  runId: string,
  caseId: string,
  tagId: number,
  body: Partial<CaseTagInput> & { actor?: string },
): Promise<{ tag: CaseTag }> {
  return api(caseUrl(caseId, runId, `tags/${tagId}`), { method: "PATCH", body: JSON.stringify(body) });
}

export function deleteCaseTag(
  runId: string,
  caseId: string,
  tagId: number,
  actor?: string,
): Promise<{ tag: CaseTag; removed_from_marks: number }> {
  const suffix = `tags/${tagId}${actor ? `?actor=${enc(actor)}` : ""}`;
  return api(caseUrl(caseId, runId, suffix), { method: "DELETE" });
}

export interface TagBatchBody {
  tag_ids?: number[];
  remove_tag_ids?: number[];
  propagate_by_hash?: boolean;
  reviewer?: string;
}

export interface TagBatchResult {
  applied_count: number;
  changed_count: number;
  created_count: number;
  /** The requested targets' versions before and after (not the same-hash rows it spread to). */
  marks?: Array<Record<string, unknown>>;
  propagation?: {
    hash_values: number;
    matched_file_rows: number;
    added_rows: number;
    hashless_targets: number;
    cap: number;
  };
}

/** `POST /api/case-db/review-batch` with tag ids (and optional same-hash propagation). */
export function postTagBatch(
  handle: CaseDbHandle,
  runId: string,
  targets: ReviewBatchTarget[],
  body: TagBatchBody,
): Promise<TagBatchResult> {
  return api<TagBatchResult>("/api/case-db/review-batch", {
    method: "POST",
    body: JSON.stringify({
      database: handle.database,
      case_id: handle.case_id,
      run_id: runId,
      targets,
      ...body,
    }),
  });
}

// --- histogram ---------------------------------------------------------------

export interface HistogramBar {
  key: string;
  label: string;
  group: "collection" | "artifact";
  count: number;
  baseline_count?: number;
  delta?: number;
}

export interface HistogramBaseline {
  id: number;
  case_id: string;
  name: string;
  run_id: string;
  created_by: string;
  created_at: string;
  category_count: number;
}

export interface RunHistogramPayload {
  run_id: string;
  case_id: string;
  bars: HistogramBar[];
  total: number;
  baseline?: HistogramBaseline;
  baseline_total?: number;
}

export function getRunHistogram(
  runId: string,
  compare?: number | null,
  signal?: AbortSignal,
): Promise<RunHistogramPayload> {
  const query = compare ? `?compare=${compare}` : "";
  return api<RunHistogramPayload>(`/api/runs/${enc(runId)}/histogram${query}`, { signal });
}

export function listHistogramBaselines(
  runId: string,
  caseId: string,
): Promise<{ exists: boolean; baselines: HistogramBaseline[] }> {
  return api(caseUrl(caseId, runId, "histogram-baselines"));
}

export function createHistogramBaseline(
  runId: string,
  caseId: string,
  name: string,
  createdBy?: string,
): Promise<{ baseline: HistogramBaseline }> {
  return api(caseUrl(caseId, runId, "histogram-baselines"), {
    method: "POST",
    body: JSON.stringify({ name, run_id: runId, ...(createdBy ? { created_by: createdBy } : {}) }),
  });
}

// --- history / related media / export context ---------------------------------

export interface ReviewHistoryEntry {
  version: number;
  changed_at: string;
  author: string;
  changed_fields: string[];
  note_before: string;
  note_after: string;
  tags_before: string[];
  tags_after: string[];
  status_before: string;
  status_after: string;
  /** "undo" for a Z write ("" otherwise), the verdict version it cancelled and that version's reviewer, and the
   * verdict it put back with its reviewer and time (`restored_version` null = no verdict before). */
  kind?: string;
  undone_version?: number | null;
  undone_reviewer?: string;
  restored_version?: number | null;
  restored_reviewer?: string;
  restored_at?: string;
}

/**
 * WHY: Distinct case-DB targets can share a source record locator. Use the mark's own
 * `target_type` and `target_id` when available; otherwise query by run-output locator.
 */
export function getReviewHistory(
  runId: string,
  target: { collection: string; kind?: string; locator: string } | { target_type: string; target_id: string },
  signal?: AbortSignal,
): Promise<{ entries: ReviewHistoryEntry[]; entry_count?: number }> {
  const params =
    "target_type" in target
      ? new URLSearchParams({ target_type: target.target_type, target_id: target.target_id })
      : new URLSearchParams({ collection: target.collection, locator: target.locator });
  if ("locator" in target && target.kind) params.set("kind", target.kind);
  return api(`/api/runs/${enc(runId)}/review-history?${params.toString()}`, { signal });
}

export interface RelatedMedia {
  count: number;
  paths: string[];
  source: "case-db" | "duplicate_content_groups" | "none";
  hash_algorithm?: string;
  hash?: string;
}

export function getRelatedMedia(runId: string, path: string, signal?: AbortSignal): Promise<RelatedMedia> {
  return api<RelatedMedia>(`/api/runs/${enc(runId)}/related-media?path=${enc(pathArgument(path))}`, {
    signal,
  });
}

export async function requireCsvExport(runId: string): Promise<void> {
  try {
    await api<void>(`/api/runs/${enc(runId)}/export-permission`, { cache: "no-store" });
  } catch (error) {
    if (error instanceof ApiError && error.status === 403) {
      throw new Error("이 사건의 CSV를 내보낼 권한이 없습니다.");
    }
    throw error;
  }
}

export interface ExportContext {
  linked?: boolean;
  case_id: string;
  case_number: string | null;
  evidence_number: string | null;
  evidence_name: string | null;
}

export async function getExportContext(runId: string, tagged = false): Promise<ExportContext> {
  const [local, link] = await Promise.all([
    api<ExportContext & { run_id?: string }>(`/api/runs/${enc(runId)}/export-context`),
    tagged ? getProcessingSnapshot(runId).catch(() => null) : null,
  ]);
  if (local.run_id && local.run_id !== runId) throw new Error("처리 작업이 일치하지 않습니다.");
  // WHY: Later intake links leave the run's DB key unchanged, so only a matching, unforced link can supply case and evidence numbers.
  if (
    link?.source !== "case-db" ||
    link.run_id !== runId ||
    link.snapshot.forced_link ||
    !link.case_id ||
    link.case?.case_id !== link.case_id ||
    !link.evidence_citation_id ||
    link.evidence?.case_id !== link.case_id ||
    link.evidence.citation_id !== link.evidence_citation_id
  )
    return local;
  return {
    ...local,
    linked: true,
    case_number: link.case.case_number || null,
    evidence_number: link.evidence.evidence_number || null,
  };
}
