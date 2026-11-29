// biome-ignore-all lint/a11y/useSemanticElements: grouped toggle buttons inside the 시간 범위 fieldset use role="group" divs like the rest of the condition panel
/**
 * 사건 기간 빠른 범위 (craft-study S2) in the 조건 panel: 사건 전체 · 가장 붐빈 날 · 첫 / 마지막 활동
 * 날 with their event counts, 커서 ±5분 / ±1시간 / ±1일 around the grid's focused row, and one
 * chip per active day. Each is a toggle: pressed while the range equals it, a second press clears
 * the range. The days come from the run's timeline histogram (the query the 시간 개요 띠 and the
 * intake overview share), read in the display zone.
 */

import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { parseInstant } from "../../utils/time";
import { useGridLocalStore } from "../grid/adapter";
import { fetchTimelineHistogram } from "../views/HistogramView";
import { CURSOR_SPANS, caseRanges, cursorLabel, cursorRange, isRange } from "./caseRanges";
import { useFilterStore } from "./filterStore";

const n = (value: number) => value.toLocaleString("ko-KR");

export function CaseQuickRanges() {
  const runId = useAppStore((s) => s.route.runId);
  const { timezone } = useTimezone();
  const from = useFilterStore((s) => s.filters.from);
  const to = useFilterStore((s) => s.filters.to);
  const patch = useFilterStore((s) => s.patchFilters);
  const focusedRow = useGridLocalStore((s) => s.focusedRow);
  const histogram = useQuery({
    queryKey: ["timeline-histogram", runId] as const,
    queryFn: ({ signal }) => fetchTimelineHistogram(runId ?? "", signal),
    enabled: Boolean(runId),
    staleTime: 60_000,
    retry: false,
  });
  if (!runId) return null;
  const { ranges, days } = caseRanges(histogram.data, timezone);
  // Pressed while the range is this one; a second press clears the range.
  const toggle = (range: { from: string; to: string }) =>
    isRange(from, to, range)
      ? patch({ from: undefined, to: undefined })
      : patch({ from: range.from, to: range.to });

  const cursorMs = parseInstant(focusedRow?.timestamp)?.getTime() ?? null;
  const cursorRanges = CURSOR_SPANS.map((span) => ({
    ...span,
    ...(cursorMs === null ? { from: "", to: "" } : cursorRange(cursorMs, span.ms)),
  }));

  let rangeBody: ReactNode;
  if (histogram.isPending) rangeBody = <span className="filter-empty">사건 기간을 읽는 중…</span>;
  else if (histogram.isError) rangeBody = <span className="filter-empty">사건 기간을 읽지 못했습니다.</span>;
  else if (!ranges.length) rangeBody = <span className="filter-empty">시각이 있는 이벤트가 없습니다.</span>;
  else
    rangeBody = (
      <div className="filter-quick-list" role="group" aria-label="사건 기간">
        {ranges.map((range) => (
          <button
            key={range.id}
            type="button"
            className="filter-quick-item"
            aria-pressed={isRange(from, to, range)}
            aria-label={`${range.label} ${range.detail} ${n(range.count)}건`}
            onClick={() => toggle(range)}
          >
            <span className="filter-quick-label">{range.label}</span>
            <span className="filter-quick-detail">{range.detail}</span>
            <span className="filter-quick-count">{n(range.count)}건</span>
          </button>
        ))}
      </div>
    );

  return (
    <div className="filter-quick">
      {rangeBody}
      <div className="filter-cursor" role="group" aria-label="커서 행 기준 범위">
        <span className="filter-range-label">
          {cursorMs === null ? "커서 행 ±" : `커서 ${cursorLabel(cursorMs, timezone)} ±`}
        </span>
        <div className="segmented filter-segment">
          {cursorRanges.map((span) => (
            <button
              key={span.id}
              type="button"
              disabled={cursorMs === null}
              aria-pressed={cursorMs !== null && isRange(from, to, span)}
              aria-label={`커서 행 ${span.label}`}
              title={cursorMs === null ? "표에서 시각이 있는 행을 고르면 그 시각 앞뒤로 좁힙니다" : undefined}
              onClick={() => toggle(span)}
            >
              {span.label}
            </button>
          ))}
        </div>
      </div>
      {days.length > 1 ? (
        <div className="filter-days" role="group" aria-label="활동 있는 날짜">
          {days.map((day) => (
            <button
              key={day.id}
              type="button"
              className="filter-day"
              aria-pressed={isRange(from, to, day)}
              aria-label={`${day.label} ${n(day.count)}건`}
              onClick={() => toggle(day)}
            >
              <span>{day.label}</span>
              <span className="filter-day-count">{n(day.count)}</span>
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}
