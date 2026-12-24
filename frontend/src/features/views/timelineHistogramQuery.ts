import type { QueryFunctionContext } from "@tanstack/react-query";
import { api } from "../../api/client";
import { useRoute, useTimezone } from "../../state/hooks";
import { zoneName } from "../../utils/time";
import {
  clientOnlyFilters,
  EMPTY_FILTERS,
  filtersToRoutePatch,
  partitionFilters,
} from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { conditionQueryString, orderedRange, type ServerConditionParams } from "../filters/rowConditions";
import { emitTimeRangeFilter } from "./filterEvent";
import type { TimelineClientFilters } from "./filteredTimelineHistogram";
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

function layoutQuery(runId: string, conditions?: ServerConditionParams) {
  return {
    queryKey: conditions ? ["timeline-histogram", runId, conditions] : ["timeline-histogram", runId],
    queryFn: ({ signal }: { signal: AbortSignal }) => fetchTimelineHistogram(runId, signal, conditions),
    staleTime: 60_000,
    retry: false,
  };
}

export function histogramQuery(
  runId: string,
  conditions?: ServerConditionParams,
  clientFilters?: TimelineClientFilters,
) {
  if (!clientFilters) return layoutQuery(runId, conditions);
  // Reuse the UTC layout for every client predicate within this date window.
  const bounds = Object.fromEntries(
    Object.entries(conditions ?? {}).filter(([key]) => key === "from" || key === "to"),
  );
  const ranged = Object.keys(bounds).length > 0;
  return {
    queryKey: ["timeline-grid-histogram", runId, conditions ?? null, clientFilters],
    queryFn: async ({ client, signal }: QueryFunctionContext): Promise<TimelineHistogramPayload> => {
      const layout = await client.fetchQuery(layoutQuery(runId, ranged ? bounds : undefined));
      signal.throwIfAborted();
      if (!layout.supports_histogram_rows) {
        // Older APIs cannot supply the per-row classification. Keep the disclosed old-server scope.
        return { ...layout, legacyScope: ranged && layout.plot_start && layout.plot_end ? "range" : "whole" };
      }
      const { filteredTimelineHistogram } = await import("./filteredTimelineHistogram");
      return filteredTimelineHistogram(runId, layout, conditions, clientFilters, signal);
    },
    staleTime: 60_000,
    retry: false,
  };
}

export function useTimelineHistogramScope() {
  const filters = useFilterStore((s) => s.filters);
  const { route, patchRoute } = useRoute();
  const { timezone } = useTimezone();
  const plan = partitionFilters({ id: "timeline" }, filters, [], timezone);
  const text = route.q?.trim() ?? "";
  const hasServerTypes = Boolean(plan.server.artifactTypes?.length);
  const clientFilters =
    text || plan.clientLabels.length || hasServerTypes
      ? {
          filters: {
            ...clientOnlyFilters(filters, plan),
            ...(hasServerTypes ? { types: plan.server.artifactTypes as string[] } : {}),
          },
          text,
          timezone,
        }
      : undefined;
  const conditions = plan.server.conditions;
  const basis = clientFilters || conditions ? "현재 필터 기준" : "전체 처리 작업 기준";

  function openRows(from: string, to: string, legacyScope?: TimelineHistogramPayload["legacyScope"]) {
    // Bars are drawn at millisecond resolution. Keep a more precise grid constraint at either edge.
    const original = orderedRange(filters.from, filters.to);
    if (original.from && /\.\d{4}/.test(original.from) && Date.parse(from) === Date.parse(original.from))
      from = original.from;
    if (original.to && /\.\d{4}/.test(original.to) && Date.parse(to) === Date.parse(original.to))
      to = original.to;
    // One navigation keeps the original view/filters available in browser history.
    patchRoute({
      ...(legacyScope ? { ...filtersToRoutePatch(EMPTY_FILTERS), q: undefined } : {}),
      view: undefined,
      from,
      to,
    });
    emitTimeRangeFilter(from, to);
  }

  return { filters, conditions, clientFilters, basis, timezone, zone: zoneName(timezone), openRows };
}

export function histogramCounts(data: TimelineHistogramPayload, basis: string) {
  const n = (value: number) => value.toLocaleString("ko-KR");
  const counts = [
    data.legacyScope === "whole"
      ? "전체 처리 작업 기준 (행 필터 미적용)"
      : data.legacyScope === "range"
        ? "선택 기간 기준 (행 필터 미적용)"
        : basis,
    `이벤트 ${n(data.matched_events ?? data.total_events ?? data.parsed_events)}건 중 막대 ${n(data.parsed_events)}건`,
  ];
  if (data.unconfirmed_events) counts.push(`시간대 미확정 현지 시각 ${n(data.unconfirmed_events)}건 제외`);
  if (data.time_undecided_rows)
    counts.push(`시간대가 없어 기간 안인지 정할 수 없는 ${n(data.time_undecided_rows)}건 제외`);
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

export function familyFallback(
  conditions: ServerConditionParams | undefined,
  data: TimelineHistogramPayload | undefined,
  ranged: boolean,
): { allFamilies: boolean; legacyScope: TimelineHistogramPayload["legacyScope"] } {
  const allFamilies = Boolean(
    conditions?.family &&
      data &&
      (data.legacyScope || (!data.supports_histogram_rows && data.matched_events === undefined)),
  );
  return {
    allFamilies,
    legacyScope: data?.legacyScope ?? (allFamilies ? (ranged ? "range" : "whole") : undefined),
  };
}
