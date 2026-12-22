import { announce } from "../../../a11y/announcer";
import { ApiError } from "../../../api/client";
import { type CaseDbHandle, ensureCaseDb } from "../../../api/collections";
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

/** WHY: Reimporting a run can replace the database holding its verdicts, invalidating the cached handle. */
export function resetCaseDbHandles(): void {
  caseDbHandles.clear();
  settledRuns.clear();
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
  const pending = ensureCaseDb(runId).then(
    (handle) => {
      settledRuns.add(runId);
      return handle;
    },
    (error: unknown) => {
      caseDbHandles.delete(runId);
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
