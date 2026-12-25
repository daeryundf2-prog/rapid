// biome-ignore-all lint/a11y/useSemanticElements: grouped toggle buttons inside the 시간 범위 fieldset use role="group" divs like the rest of the condition panel
/**
 * WHY: Case ranges read timeline timestamps in the display zone, so a past case is not filtered
 * against today's date.
 */

import { useQuery } from "@tanstack/react-query";
import { type ReactNode, useEffect } from "react";
import { api } from "../../api/client";
import type { GridRow } from "../../contracts/collection";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { emit, filterApplied } from "../../telemetry/telemetry";
import { rowTimeZone } from "../../utils/evidenceZone";
import { exactEvidenceTime, parseInstant } from "../../utils/time";
import { useGridLocalStore } from "../grid/adapter";
import type { TimelineHistogramPayload } from "../views/histogram";
import { CURSOR_SPANS, caseRanges, cursorLabel, cursorRange, isRange } from "./caseRanges";
import { filterReportCount, filterReportScope, useFilterStore } from "./filterStore";

const n = (value: number) => value.toLocaleString("ko-KR");

/** WHY: Persist the cursor timestamp across panel remounts so reopening can still clear the range. */
let appliedCursorMs: number | null = null;

/**
 * WHY: A source timestamp without an established zone must remain a wall clock, not anchor a range.
 */
function cursorOf(row: GridRow | null, tz: string): { ms: number | null; reason: string } {
  if (!row) return { ms: null, reason: "표에서 시각이 있는 행을 고르면 그 시각 앞뒤로 좁힙니다" };
  const reading = exactEvidenceTime(row.timestamp, tz, { sourceZone: rowTimeZone(row) });
  if (reading?.zoneStatus === "wall-clock-zone-undetermined")
    return {
      ms: null,
      reason: "커서 행의 시각은 시간대가 정해지지 않은 현지 시각이라 범위를 만들 수 없습니다",
    };
  if (reading?.zoneStatus === "date-only")
    return { ms: null, reason: "커서 행에는 날짜만 있고 시각이 없어 범위를 만들 수 없습니다" };
  const ms = parseInstant(row.timestamp)?.getTime() ?? null;
  return ms === null ? { ms, reason: "커서 행에 시각이 없습니다" } : { ms, reason: "" };
}

export function CaseQuickRanges() {
  const runId = useAppStore((s) => s.route.runId);
  // WHY: Files and artifacts filter their own row timestamps, so timeline ranges need not describe them.
  const onTimeline = useAppStore((s) => s.route.collection === "timeline");
  const { timezone } = useTimezone();
  const from = useFilterStore((s) => s.filters.from);
  const to = useFilterStore((s) => s.filters.to);
  const familyFiltered = useFilterStore((s) => Boolean(s.filters.family?.length));
  const patch = useFilterStore((s) => s.patchFilters);
  const report = useFilterStore((s) => s.report);
  // WHY: An empty grid clears row identity but may retain a row object from a different case.
  const focusedRow = useGridLocalStore((s) =>
    s.focusedRowKey !== null && s.focusedRow?.rowKey === s.focusedRowKey ? s.focusedRow : null,
  );
  // WHY: timestamps whose source zone is unknown have no place on the day axis; the counts leave them out.
  const histogram = useQuery({
    queryKey: ["timeline-histogram", runId, "instants"] as const,
    queryFn: ({ signal }) =>
      api<TimelineHistogramPayload>(
        `/api/runs/${encodeURIComponent(runId ?? "")}/timeline-histogram?instants=1`,
        { signal },
      ),
    enabled: Boolean(runId) && onTimeline,
    staleTime: 60_000,
    retry: false,
  });
  const cursor = cursorOf(focusedRow, timezone);
  // WHY: Preserve the applied timestamp when filtering moves the grid cursor; a restored URL can recover it from the live cursor.
  const applied = [appliedCursorMs, cursor.ms]
    .flatMap((at) => (at === null ? [] : CURSOR_SPANS.map((span) => ({ at, span }))))
    .find(({ at, span }) => isRange(from, to, cursorRange(at, span.ms)));
  const appliedAt = applied?.at ?? null;
  useEffect(() => {
    if (appliedAt !== null) appliedCursorMs = appliedAt;
  }, [appliedAt]);
  if (!runId) return null;
  const { ranges, days, unit } = caseRanges(histogram.data, timezone);
  const toggle = (range: { from: string; to: string }) => {
    if (isRange(from, to, range)) {
      patch({ from: undefined, to: undefined });
      return;
    }
    patch({ from: range.from, to: range.to });
    emit(filterApplied("quick_range", filterReportScope(report), filterReportCount(report)));
  };
  const elsewhere = applied && applied.at !== cursor.ms ? applied.at : null;

  const undetermined = histogram.data?.zone_undetermined_events ?? 0;
  let rangeBody: ReactNode;
  if (!onTimeline)
    rangeBody = (
      <span className="filter-empty">
        사건 기간 빠른 범위(사건 전체·날짜별)는 타임라인 목록에서 씁니다. 타임라인 이벤트의 시각으로 센 범위라
        이 목록의 행 시각과 맞지 않습니다.
      </span>
    );
  else if (histogram.isPending) rangeBody = <span className="filter-empty">사건 기간을 읽는 중…</span>;
  else if (histogram.isError) rangeBody = <span className="filter-empty">사건 기간을 읽지 못했습니다.</span>;
  else if (!ranges.length) rangeBody = <span className="filter-empty">시각이 있는 이벤트가 없습니다.</span>;
  else
    rangeBody = (
      <div className="filter-quick-list" role="group" aria-label="사건 기간">
        {ranges.map((range) => (
          <button
            key={range.id}
            type="button"
            data-testid="case-quick-ranges.button.case-range"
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
      {onTimeline && familyFiltered && ranges.length > 0 ? (
        <span className="filter-empty">
          빠른 범위의 건수는 모든 계열 기준입니다. 목록에는 계열 조건이 유지됩니다.
        </span>
      ) : null}
      {rangeBody}
      {onTimeline && undetermined > 0 ? (
        <span className="filter-empty" data-testid="quick-undetermined">
          시간대가 정해지지 않은 현지 시각 {n(undetermined)}건은 위 건수에서 뺐습니다. 어느 시간대로 읽어도
          범위 안인 것만 목록에 나옵니다.
        </span>
      ) : null}
      {onTimeline && unit === "range" && ranges.length ? (
        <span className="filter-empty">
          서버 집계 구간이 표시 시간대의 날짜 경계를 넘어 날짜 대신 구간으로 나눕니다.
        </span>
      ) : null}
      <div className="filter-cursor" role="group" aria-label="커서 행 기준 범위">
        <span className="filter-range-label">
          {cursor.ms === null ? "커서 행 ±" : `커서 ${cursorLabel(cursor.ms, timezone)} ±`}
        </span>
        <div className="segmented filter-segment">
          {CURSOR_SPANS.map((span) => {
            const pressed = applied?.span.id === span.id;
            return (
              <button
                key={span.id}
                type="button"
                disabled={!pressed && cursor.ms === null}
                aria-pressed={pressed}
                aria-label={`커서 행 ${span.label}`}
                title={
                  pressed && elsewhere !== null
                    ? `${cursorLabel(elsewhere, timezone)} ${span.label} 적용 중: 누르면 풉니다`
                    : cursor.ms === null
                      ? cursor.reason
                      : undefined
                }
                onClick={() => {
                  if (pressed) {
                    appliedCursorMs = null;
                    patch({ from: undefined, to: undefined });
                  } else if (cursor.ms !== null) {
                    appliedCursorMs = cursor.ms;
                    patch(cursorRange(cursor.ms, span.ms));
                    emit(filterApplied("quick_range", filterReportScope(report), filterReportCount(report)));
                  }
                }}
              >
                {span.label}
              </button>
            );
          })}
        </div>
        {elsewhere !== null ? (
          <span className="filter-empty">적용 중: {cursorLabel(elsewhere, timezone)} 기준</span>
        ) : null}
      </div>
      {onTimeline && days.length > 1 ? (
        <div className="filter-days" role="group" aria-label="활동 있는 날짜">
          {days.map((day) => (
            <button
              key={day.id}
              type="button"
              data-testid="case-quick-ranges.button.active-day"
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
