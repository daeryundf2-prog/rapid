import { announce } from "../../../a11y/announcer";
import { ensureCaseDb } from "../../../api/caseDb";
import { ApiError } from "../../../api/client";
import type { CaseDbHandle } from "../../../api/collections";
import { useAppStore } from "../../../state/store";

/** WHY: The examiner needs the store that actually recorded the verdict to retrieve it later. */
export type ReviewStore = "case-db" | "bookmarks";

/**
 * WHY: A case.json bookmark and a case DB verdict have different storage locations. The examiner needs a
 * notice when the bookmark was used.
 */
export const BOOKMARK_FALLBACK_NOTICE = "케이스 DB를 만들 수 없어 case.json 북마크에 저장했습니다";

const caseDbHandles = new Map<string, Promise<CaseDbHandle | null>>();

const settledRuns = new Set<string>();

const replacements = new Map<string, number>();

/** WHY: Reimporting a run can replace the case holding its verdicts, invalidating the cached handle. */
export function resetCaseDbHandles(runId?: string): void {
  if (runId === undefined) {
    caseDbHandles.clear();
    settledRuns.clear();
    confirmed.clear();
    return;
  }
  caseDbHandles.delete(runId);
  settledRuns.delete(runId);
  confirmed.delete(runId);
  replacements.set(runId, replacementsOf(runId) + 1);
}

export function replacementsOf(runId: string): number {
  return replacements.get(runId) ?? 0;
}

/** WHY: a verdict names a row by its position; after a re-import another record can sit there. */
export function refuseReplacedRun(runId: string, seen: number): void {
  if (replacementsOf(runId) !== seen)
    throw new Error("처리 작업을 다시 가져와 이 판정을 저장하지 않았습니다. 새 목록에서 다시 판정하세요.");
}

/**
 * WHY: A first import can take minutes. Queuing a verdict warrants a different status from confirming that
 * it was written.
 */
export const CASE_DB_PREPARING_NOTICE = "케이스 DB 준비 중… 완료되면 표시가 적용됩니다";

function notifyPreparing(): void {
  announce(CASE_DB_PREPARING_NOTICE);
  useAppStore.getState().showNotice(CASE_DB_PREPARING_NOTICE);
}

function apiReason(error: ApiError): string {
  return error.message && error.message !== `HTTP ${error.status}` ? error.message : `HTTP ${error.status}`;
}

/**
 * WHY: An unavailable case DB can redirect a verdict to case.json. Authentication, network and server
 * failures must remain visible to the examiner.
 */
function caseDbHandle(runId: string): Promise<CaseDbHandle | null> {
  const cached = caseDbHandles.get(runId);
  if (cached) return cached;
  const pending: Promise<CaseDbHandle | null> = ensureCaseDb(runId).then(
    (handle) => {
      if (caseDbHandles.get(runId) === pending) settledRuns.add(runId);
      const lost = handle.import_result?.review_marks?.not_linked.length ?? 0;
      if (lost > 0) {
        const text = `결과가 바뀌어 판정 ${lost.toLocaleString("ko-KR")}건을 새 행에 잇지 못했습니다. 보고 화면의 '다시 확인할 이전 판정'에서 확인하세요.`;
        announce(text, { politeness: "assertive" });
        useAppStore.getState().showNotice(text);
      }
      return handle;
    },
    (error: unknown) => {
      if (caseDbHandles.get(runId) === pending) caseDbHandles.delete(runId);
      if (error instanceof ApiError && error.status < 500 && error.status !== 401) {
        announce(`케이스 DB를 만들 수 없습니다(${apiReason(error)}). ${BOOKMARK_FALLBACK_NOTICE}`);
        return null;
      }
      throw error;
    },
  );
  caseDbHandles.set(runId, pending);
  return pending;
}

const confirmed = new Set<string>();

/** WHY: until `case-db/ensure` has compared the result files, the server keeps verdicts off rows it cannot vouch for. */
export async function confirmRunCaseDb(runId: string): Promise<boolean> {
  if (confirmed.has(runId)) return false;
  confirmed.add(runId);
  return (await caseDbHandle(runId)) !== null;
}

type ReviewListener = (runId: string, store: ReviewStore) => void;

const listeners = new Set<ReviewListener>();

/** WHY: Review counts and overlays must reflect the store that recorded the verdict. */
export function onReviewApplied(listener: ReviewListener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function ensureRunCaseDb(runId: string): Promise<CaseDbHandle | null> {
  const pending = caseDbHandle(runId);
  if (!settledRuns.has(runId)) notifyPreparing();
  return pending;
}

export function notifyReviewApplied(runId: string, store: ReviewStore = "case-db"): void {
  for (const listener of listeners) listener(runId, store);
}
