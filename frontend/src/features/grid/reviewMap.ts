/**
 * Review state overlay: the run's case-DB marks (GET /review-map, react-query
 * key ["review-map", runId]) laid over grid rows by run-output locator, so the
 * status chips show the stored state after a reload. Marks invalidate the map
 * and the review counts (useReviewInvalidation).
 */

import { type QueryClient, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { announce } from "../../a11y";
import { getReviewMap, type MarkVersionEntry, type ReviewMapMark } from "../../api/caseDb";
import { onOutputsNews } from "../../api/outputsId";
import type { GridRow } from "../../contracts/collection";
import { useAppStore } from "../../state/store";
import {
  betweenReviewWrites,
  markKeys,
  markWriteSeq,
  rememberReviewMarks,
  reviewKey,
  reviewWritesSettled,
} from "../review/markVersions";
import { toReviewStatus } from "./columns/common";
import { confirmRunCaseDb, onReviewApplied, reviewLocatorTarget } from "./reviewActions";

export type ReviewMap = ReadonlyMap<string, ReviewMapMark>;

export const OUTPUTS_CHANGED_NOTICE =
  "이 화면을 연 뒤 처리 결과 파일이 바뀌었습니다. 화면을 새로 고친 뒤 판정하세요.";

export const reviewMapKey = (runId: string | null) => ["review-map", runId] as const;

/** Maps that list every mark of the run (not truncated): a row without one there has no mark. */
const limitedMaps = new WeakSet<ReviewMap>();
const completeMaps = new WeakSet<ReviewMap>();
/** Per map: version tokens of the marks the board leaves out (cleared / assignment-only), by key. */
const hiddenVersions = new WeakMap<ReviewMap, ReadonlyMap<string, number>>();

/** WHY: the first list of a run is shown even when a verdict was being stored while it loaded; it may not hold that verdict. */
const overtakenMaps = new WeakSet<ReviewMap>();
/** WHY: of those, the lists that still have to be read again for the verdict they may miss. */
const unreadVerdicts = new WeakSet<ReviewMap>();

/** WHY: a verdict given before any list was loaded still stands over such a `map`. */
export function mayMissFirstVerdicts(map: ReviewMap | undefined): boolean {
  return map !== undefined && overtakenMaps.has(map);
}

export function buildReviewMap(
  marks: readonly ReviewMapMark[],
  complete = false,
  hidden: readonly MarkVersionEntry[] = [],
): ReviewMap {
  const map = new Map<string, ReviewMapMark>();
  for (const mark of marks) {
    for (const key of markKeys(mark)) map.set(key, mark);
  }
  const versions = new Map<string, number>();
  for (const entry of hidden) {
    if (typeof entry.version === "number")
      for (const key of markKeys(entry)) versions.set(key, entry.version);
  }
  if (complete) completeMaps.add(map);
  if (versions.size) hiddenVersions.set(map, versions);
  return map;
}

/** The review-map key of a grid row (null for rows without a run-output locator). */
export function rowReviewKey(row: GridRow): string | null {
  if (row.ref.collection === "review") return null;
  const target = reviewLocatorTarget(row);
  return target ? reviewKey(target.collection, target.kind, target.locator) : null;
}

/**
 * WHY: Verdict attribution needs the full mark; writes need its version even when the board hides
 * a cleared or assignment-only mark. Only a complete map can establish version 0 for an absent mark.
 */
export function overlayReview(row: GridRow, map: ReviewMap | undefined): GridRow {
  if (!map) return row;
  const key = rowReviewKey(row);
  const mark = key ? map.get(key) : undefined;
  if (!mark) {
    const hidden = key ? hiddenVersions.get(map)?.get(key) : undefined;
    const version = hidden ?? (key && completeMaps.has(map) ? 0 : undefined);
    if (key && version === undefined && limitedMaps.has(map))
      return { ...row, fields: { ...row.fields, reviewUnknown: true } };
    return version !== undefined && row.fields.markVersion !== version
      ? { ...row, fields: { ...row.fields, markVersion: version } }
      : row;
  }
  return {
    ...row,
    // An explicit `unreviewed` mark (a cleared toggle) clears the row's status too.
    reviewStatus:
      mark.status === "unreviewed"
        ? toReviewStatus(null, mark.include_in_report)
        : (toReviewStatus(mark.status, mark.include_in_report) ?? row.reviewStatus),
    tags: mark.tags.length > 0 ? mark.tags : row.tags,
    fields: {
      ...row.fields,
      ...(mark.note ? { note: mark.note } : {}),
      includeInReport: mark.include_in_report,
      ...(typeof mark.version === "number" ? { markVersion: mark.version } : {}),
      reviewMark: mark,
    },
  };
}

async function readAgainOnceConfirmed(queryClient: QueryClient, runId: string): Promise<void> {
  try {
    if (!(await confirmRunCaseDb(runId))) return;
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    useAppStore.getState().showNotice(`저장된 판정을 결과 파일과 맞춰 보지 못했습니다: ${reason}`);
    return;
  }
  await queryClient.invalidateQueries({ predicate: (query) => query.queryKey.includes(runId) });
}

export interface ReviewMapState {
  map: ReviewMap | undefined;
  error: Error | null;
  /** WHY: One response may contain only part of the verdict history. */
  limited: boolean;
  refetch: () => void;
}

/** The run's review map (cached; invalidated after every applied mark). Each load also records the
 * marks' versions, which the next write sends back (F14). */
export function useReviewMap(runId: string | null, enabled = true): ReviewMapState {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: reviewMapKey(runId),
    queryFn: async ({ signal }) => {
      const first = queryClient.getQueryData(reviewMapKey(runId)) === undefined;
      const { answer, overtaken } = await betweenReviewWrites(runId as string, first, async () => ({
        since: markWriteSeq(),
        payload: await getReviewMap(runId as string, signal),
      }));
      const { since, payload } = answer;
      if (payload.outputs_confirmed === false) void readAgainOnceConfirmed(queryClient, runId as string);
      const marks = payload.marks ?? [];
      const hidden = payload.hidden ?? [];
      const complete = payload.truncated !== true && payload.hidden_truncated !== true;
      rememberReviewMarks(runId as string, [...marks, ...hidden], !complete, since);
      const map = buildReviewMap(marks, complete, hidden);
      if (!complete) limitedMaps.add(map);
      if (overtaken) {
        overtakenMaps.add(map);
        unreadVerdicts.add(map);
      }
      return map;
    },
    enabled: enabled && runId !== null,
    staleTime: 30_000,
    retry: false,
  });
  const map = query.data;
  useEffect(() => {
    // WHY: the reload each stored verdict asks for is lost while the first list still loads.
    if (runId === null || !map || !unreadVerdicts.delete(map)) return;
    void reviewWritesSettled(runId).then(() =>
      queryClient.invalidateQueries({ queryKey: reviewMapKey(runId) }),
    );
  }, [queryClient, runId, map]);
  const error =
    query.error instanceof Error ? query.error : query.error ? new Error(String(query.error)) : null;
  return {
    map,
    error,
    limited: map !== undefined && limitedMaps.has(map),
    refetch: () => {
      void query.refetch();
    },
  };
}

/** WHY: Compound searches also read current verdict fields from the case database. */
function reviewSearch(key: readonly unknown[]): boolean {
  const [head, , spec] = key;
  const text =
    head === "search-count"
      ? spec
      : head === "collection" && spec === "search"
        ? JSON.stringify(key[5])
        : null;
  return typeof text === "string" && /\b(?:review|tag|note|bookmark)\s*:/i.test(text);
}

export function invalidateReviewQueries(queryClient: QueryClient, runId: string): Promise<void> {
  return queryClient.invalidateQueries({
    predicate: (query) => {
      const [head, run, collection] = query.queryKey as unknown[];
      if (run !== runId) return false;
      return (
        reviewSearch(query.queryKey) ||
        head === "review-counts" ||
        head === "review-map" ||
        head === "timeline-grid-histogram" ||
        (head === "collection" && collection === "review")
      );
    },
  });
}

/** Mounted once by the app: every applied mark refreshes review counts, the map and the review board. */
export function useReviewInvalidation(): void {
  const queryClient = useQueryClient();
  useEffect(
    () =>
      onOutputsNews((runId, news, askedAt) => {
        if (news === "changed") {
          announce(OUTPUTS_CHANGED_NOTICE, { politeness: "assertive" });
          useAppStore.getState().showNotice(OUTPUTS_CHANGED_NOTICE);
          return;
        }
        // WHY: rows read before the id was asked for can show evidence of earlier result files.
        void queryClient.invalidateQueries({
          predicate: ({ queryKey, state }) =>
            queryKey.includes(runId) &&
            queryKey[0] !== "review-map" &&
            state.dataUpdatedAt > 0 &&
            state.dataUpdatedAt < askedAt,
        });
      }),
    [queryClient],
  );
  useEffect(
    () =>
      onReviewApplied((runId) => {
        void invalidateReviewQueries(queryClient, runId);
      }),
    [queryClient],
  );
}
