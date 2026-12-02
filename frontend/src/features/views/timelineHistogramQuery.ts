import { api } from "../../api/client";
import { useRoute, useTimezone } from "../../state/hooks";
import { zoneName } from "../../utils/time";
import { EMPTY_FILTERS, filtersToRoutePatch, partitionFilters } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { conditionQueryString, type ServerConditionParams } from "../filters/rowConditions";
import { emitTimeRangeFilter } from "./filterEvent";
import type { TimelineHistogramPayload } from "./histogram";

/** The same row conditions, including repeated values and display zone, as the timeline grid. */
export function fetchTimelineHistogram(
  runId: string,
  signal?: AbortSignal,
  conditions?: ServerConditionParams,
) {
  const query = conditionQueryString(conditions).replace(/^&/, "?");
  return api<TimelineHistogramPayload>(`/api/runs/${encodeURIComponent(runId)}/timeline-histogram${query}`, {
    signal,
  });
}

export function histogramQuery(runId: string, conditions?: ServerConditionParams) {
  return {
    queryKey: conditions ? ["timeline-histogram", runId, conditions] : ["timeline-histogram", runId],
    queryFn: ({ signal }: { signal: AbortSignal }) => fetchTimelineHistogram(runId, signal, conditions),
    staleTime: 60_000,
    retry: false,
  };
}

export function useTimelineHistogramScope() {
  const filters = useFilterStore((s) => s.filters);
  const { route, patchRoute } = useRoute();
  const { timezone } = useTimezone();
  const plan = partitionFilters({ id: "timeline" }, filters, [], timezone);
  const ignored = [...plan.clientLabels];
  if (route.q?.trim()) ignored.push("검색어");
  const wholeRun = ignored.length > 0;
  const conditions = wholeRun ? undefined : plan.server.conditions;
  const basis = wholeRun ? "전체 런 기준 (행 필터 미적용)" : conditions ? "현재 필터 기준" : "전체 런 기준";

  function openRows(from: string, to: string) {
    // One navigation keeps the original view/filters available in browser history.
    patchRoute({
      ...(wholeRun ? { ...filtersToRoutePatch(EMPTY_FILTERS), q: undefined } : {}),
      view: undefined,
      from,
      to,
    });
    emitTimeRangeFilter(from, to);
  }

  return { filters, conditions, ignored, basis, timezone, zone: zoneName(timezone), openRows };
}

export function histogramCounts(data: TimelineHistogramPayload, basis: string) {
  const n = (value: number) => value.toLocaleString("ko-KR");
  const counts = [
    basis,
    `이벤트 ${n(data.matched_events ?? data.total_events ?? data.parsed_events)}건 중 막대 ${n(data.parsed_events)}건`,
  ];
  if (data.unconfirmed_events) counts.push(`시간대 미확정 현지 시각 ${n(data.unconfirmed_events)}건 제외`);
  if (data.unparsed_events) counts.push(`시각을 해석할 수 없는 이벤트 ${n(data.unparsed_events)}건 제외`);
  if (data.out_of_range_count) counts.push(`표시 기간 밖 ${n(data.out_of_range_count)}건 제외`);
  if (data.partial_events) counts.push(`집계 대상 중 부분 결과 ${n(data.partial_events)}건`);
  if (data.inputs_partial || data.partial_input_kinds?.length || data.plan_status === "partial") {
    counts.push(
      data.partial_input_kinds?.length
        ? `부분 수집 출처: ${data.partial_input_kinds.join(", ")}`
        : "부분 수집",
    );
  }
  if (data.plan_status === "skipped") counts.push("타임라인 수집 건너뜀");
  if (data.plan_status === "cancelled") counts.push("타임라인 수집 취소됨");
  return counts.join(" · ");
}
