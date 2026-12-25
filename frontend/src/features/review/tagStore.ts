/**
 * Case tags of the open run (AXIOM E3): one small store shared by the tag manager, the digit
 * keys (1–9), the 검토 tree nodes, the propagate command and the grid/viewer chips.
 * Loaded on demand; refreshed after every applied mark (onReviewApplied) and every tag edit.
 */

import { useEffect } from "react";
import { create } from "zustand";
import { getReviewCounts } from "../../api/caseDb";
import type { CaseDbHandle } from "../../api/collections";
import {
  type CaseTag,
  type CaseTagInput,
  createCaseTag,
  deleteCaseTag,
  listCaseTags,
  updateCaseTag,
} from "../../api/reviewTools";
import { ensureRunCaseDb, notifyReviewApplied, onReviewApplied } from "../grid/reviewActions";
import { errorText } from "../viewer/useAsync";
import { currentReviewer } from "./author";

export type TagLoadStatus = "idle" | "loading" | "ready" | "error";

export interface CaseTagState {
  runId: string | null;
  caseId: string | null;
  /** The run has a case DB (tags exist only then). */
  exists: boolean;
  tags: CaseTag[];
  status: TagLoadStatus;
  error: string | null;
}

const INITIAL: CaseTagState = {
  runId: null,
  caseId: null,
  exists: false,
  tags: [],
  status: "idle",
  error: null,
};

export const useCaseTagStore = create<CaseTagState>(() => ({ ...INITIAL }));

/** The run was imported again: its tags belong to the case it has now. */
export function reloadReplacedTags(runId: string): void {
  if (useCaseTagStore.getState().runId !== runId) return;
  useCaseTagStore.setState({ ...INITIAL }, true);
  loadCaseTags(runId, { force: true }).catch(() => undefined);
}

/** Tests. */
export function resetCaseTagStore(): void {
  useCaseTagStore.setState({ ...INITIAL }, true);
  pending.clear();
}

const collator = new Intl.Collator("ko", { numeric: true, sensitivity: "base" });

/** Korean label order (system tags 북마크 · 우선순위 n keep their own order first). */
export function sortTags(tags: readonly CaseTag[]): CaseTag[] {
  return [...tags].sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === "system" ? -1 : 1;
    return collator.compare(a.name, b.name);
  });
}

const pending = new Map<string, Promise<CaseTag[]>>();

/** Load (or reuse) the run's tags; `force` re-reads them. Resolves to the live tags. */
export function loadCaseTags(runId: string, options: { force?: boolean } = {}): Promise<CaseTag[]> {
  const state = useCaseTagStore.getState();
  if (!options.force && state.runId === runId && state.status === "ready") return Promise.resolve(state.tags);
  const inflight = pending.get(runId);
  if (inflight && state.runId === runId && !options.force) return inflight;
  if (state.runId !== runId) useCaseTagStore.setState({ ...INITIAL, runId, status: "loading" }, true);
  else useCaseTagStore.setState({ status: "loading", error: null });
  // An answer another load of the run overtook is not stored.
  let job: Promise<CaseTag[]> | undefined;
  const current = () => useCaseTagStore.getState().runId === runId && pending.get(runId) === job;
  job = (async () => {
    try {
      const counts = await getReviewCounts(runId);
      const caseId = typeof counts?.case_id === "string" ? counts.case_id : "";
      const payload = caseId && counts.exists !== false ? await listCaseTags(runId, caseId) : null;
      const tags = Array.isArray(payload?.tags) ? payload.tags.filter((tag) => !tag.deleted_at) : [];
      if (current()) {
        useCaseTagStore.setState({
          caseId: caseId || null,
          exists: Boolean(payload?.exists),
          tags,
          status: "ready",
          error: null,
        });
      }
      return tags;
    } catch (error) {
      if (current()) {
        useCaseTagStore.setState({ status: "error", error: errorText(error) });
      }
      throw error;
    } finally {
      if (pending.get(runId) === job) pending.delete(runId);
    }
  })();
  pending.set(runId, job);
  return job;
}

/** Live tags of the run, loading them when the run changes. */
export function useCaseTags(runId: string | null): CaseTagState {
  const state = useCaseTagStore();
  useEffect(() => {
    if (runId) loadCaseTags(runId).catch(() => undefined);
  }, [runId]);
  return state.runId === runId ? state : { ...INITIAL, runId };
}

/** The run's case DB handle for a tag edit (creates the DB once; Korean error when it cannot). */
export async function tagHandle(runId: string): Promise<CaseDbHandle> {
  const handle = await ensureRunCaseDb(runId);
  if (!handle) throw new Error("이 처리 작업에는 케이스 DB를 만들 수 없어 태그를 쓸 수 없습니다.");
  return handle;
}

export async function saveNewTag(runId: string, input: CaseTagInput): Promise<CaseTag> {
  const handle = await tagHandle(runId);
  const { tag } = await createCaseTag(runId, handle.case_id, { ...input, created_by: currentReviewer() });
  await loadCaseTags(runId, { force: true });
  return tag;
}

export async function saveTagChanges(
  runId: string,
  tagId: number,
  input: Partial<CaseTagInput>,
): Promise<CaseTag> {
  const handle = await tagHandle(runId);
  const { tag } = await updateCaseTag(runId, handle.case_id, tagId, { ...input, actor: currentReviewer() });
  await loadCaseTags(runId, { force: true });
  // A rename rewrites the marks that carry the tag (new mark versions, audit 2026-11-29 #7):
  // re-read the review map so the rows show the new name and expect the new versions.
  if (input.name !== undefined) notifyReviewApplied(runId);
  return tag;
}

export async function removeTag(runId: string, tagId: number): Promise<number> {
  const handle = await tagHandle(runId);
  const result = await deleteCaseTag(runId, handle.case_id, tagId, currentReviewer());
  await loadCaseTags(runId, { force: true });
  if (result.removed_from_marks) notifyReviewApplied(runId);
  return result.removed_from_marks ?? 0;
}

// Marks changed → tag counts changed: re-read the loaded run's tags (coalesced).
let refreshTimer: ReturnType<typeof setTimeout> | undefined;
onReviewApplied((runId) => {
  if (useCaseTagStore.getState().runId !== runId) return;
  if (refreshTimer) clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => {
    if (useCaseTagStore.getState().runId !== runId) return;
    loadCaseTags(runId, { force: true }).catch(() => undefined);
  }, 250);
});
