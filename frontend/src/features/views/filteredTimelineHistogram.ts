import { getReviewMap } from "../../api/caseDb";
import { fetchTimelinePage } from "../../api/collections";
import { applyColumnFilters } from "../filters/columnFilters";
import { applyClientFilters, type FilterState } from "../filters/filterModel";
import { needsReview } from "../filters/filterModel/rowMatch";
import type { ServerConditionParams } from "../filters/rowConditions";
import { timelineCollection } from "../grid/columns/timeline";
import { matchesFilter } from "../grid/gridUtils";
import { buildReviewMap, overlayReview } from "../grid/reviewMap";
import { columnResolver } from "../grid/useCollectionQuery";
import type { TimelineHistogramPayload } from "./histogram";

export interface TimelineClientFilters {
  filters: FilterState;
  text: string;
  timezone: string;
}

/** Count the same mapped, review-overlaid rows and cell values as the grid. Only a page and the
 * UTC bin counts are retained. Server facts assign each row to an instant or an exclusion. */
export async function filteredTimelineHistogram(
  runId: string,
  layout: TimelineHistogramPayload,
  conditions: ServerConditionParams | undefined,
  { filters, text, timezone }: TimelineClientFilters,
  signal: AbortSignal,
): Promise<TimelineHistogramPayload> {
  const marks = needsReview(filters) ? await getReviewMap(runId, signal) : undefined;
  if (marks?.truncated)
    throw new Error("검토 목록이 조회 한도를 넘어 이 조건의 이벤트 수를 확인할 수 없습니다.");
  const review = marks && buildReviewMap(marks.marks ?? []);
  const local = { ...filters, types: [] };
  const ref = { id: "timeline" } as const;
  const resolveColumn = columnResolver(timelineCollection, ref);
  const buckets = layout.buckets.map(({ index, start, end }) => ({ index, start, end, count: 0 }));
  const startSecond = Date.parse(buckets[0]?.start ?? "") / 1000;
  const binSeconds = layout.bucket_seconds ?? 0;
  let matched = 0;
  let parsed = 0;
  let partial = 0;
  let undecided: number | undefined;
  const excluded = { out_of_range: 0, unconfirmed: 0, unparsed: 0 };
  let offset = 0;
  for (;;) {
    const page = await fetchTimelinePage(
      runId,
      offset,
      1000,
      signal,
      conditions,
      undefined,
      true,
      text,
      filters.types,
    );
    // Older responses do not confirm server predicates. Only those need the local fallback.
    const legacy = !page.meta?.filtersApplied;
    if (page.truncated && !page.hasMore)
      throw new Error("일부 이벤트만 읽어 전체 건수를 확인할 수 없습니다.");
    if (!page.histogramRows || page.histogramRows.length !== page.rows.length)
      throw new Error("타임라인 행과 히스토그램 집계 정보가 일치하지 않습니다.");
    const rows = page.rows.map((raw, i) =>
      overlayReview(timelineCollection.mapRow(raw, offset + i, { ref, page }), review),
    );
    const accepted = new Set(
      applyColumnFilters(
        applyClientFilters(rows, legacy ? filters : local, timezone),
        filters.columns,
        resolveColumn,
        timezone,
      ),
    );
    undecided = page.timeUndecidedRows;
    page.histogramRows.forEach((fact, i) => {
      const row = rows[i];
      if (!row || !accepted.has(row) || (legacy && !matchesFilter(row, text))) return;
      matched++;
      if (fact.partial) partial++;
      if (typeof fact.time === "number") {
        const bucket = buckets[Math.floor((fact.time - startSecond) / binSeconds)];
        if (!bucket) throw new Error("타임라인이 변경됐습니다. 히스토그램을 다시 불러오세요.");
        bucket.count++;
        parsed++;
      } else {
        excluded[fact.time]++;
      }
    });
    if (!page.hasMore) break;
    if (!page.rows.length) throw new Error("다음 타임라인 페이지를 읽을 수 없습니다.");
    offset += page.rows.length;
  }
  return {
    ...layout,
    buckets,
    sources: [],
    matched_events: matched,
    parsed_events: parsed,
    partial_events: partial,
    out_of_range_count: excluded.out_of_range,
    unconfirmed_events: excluded.unconfirmed,
    unparsed_events: excluded.unparsed,
    time_undecided_rows: undecided,
    max_bucket_count: Math.max(0, ...buckets.map((bucket) => bucket.count)),
  };
}
