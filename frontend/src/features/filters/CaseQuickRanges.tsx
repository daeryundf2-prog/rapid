// biome-ignore-all lint/a11y/useSemanticElements: grouped toggle buttons inside the 시간 범위 fieldset use role="group" divs like the rest of the condition panel
/**
 * 사건 기간 빠른 범위 (craft-study S2) in the 조건 panel: 사건 전체 · 가장 붐빈 날 · 첫 / 마지막 활동
 * 날 with their event counts, 커서 ±5분 / ±1시간 / ±1일 around the grid's focused row, and one
 * chip per active day. Each is a toggle: pressed while the range equals it, a second press clears
 * the range. The days come from the run's timeline histogram (the query the 시간 개요 띠 and the
 * intake overview share), read in the display zone.
 */

import { useQuery } from "@tanstack/react-query";
import { type ReactNode, useEffect } from "react";
import { api } from "../../api/client";
import type { GridRow } from "../../contracts/collection";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { exactEvidenceTime, parseInstant } from "../../utils/time";
import { useGridLocalStore } from "../grid/adapter";
import { rowTimeZone } from "../grid/columns/common";
import type { TimelineHistogramPayload } from "../views/histogram";
import { CURSOR_SPANS, caseRanges, cursorLabel, cursorRange, isRange } from "./caseRanges";
import { useFilterStore } from "./filterStore";

const n = (value: number) => value.toLocaleString("ko-KR");

/** The instant the applied cursor range was anchored on (the panel remounts on every open). */
let appliedCursorMs: number | null = null;

/**
 * The cursor row's instant, or why there is none: no row, no time, or a wall clock whose zone the
 * evidence does not establish (shown as written, never turned into an instant).
 */
function cursorOf(row: GridRow | null, tz: string): { ms: number | null; reason: string } {
  if (!row) return { ms: null, reason: "표에서 시각이 있는 행을 고르면 그 시각 앞뒤로 좁힙니다" };
  const reading = exactEvidenceTime(row.timestamp, tz, { sourceZone: rowTimeZone(row) });
  if (reading?.zoneStatus === "wall-clock-zone-undetermined")
    return {
      ms: null,
      reason: "커서 행의 시각은 시간대가 정해지지 않은 현지 시각이라 범위를 만들 수 없습니다",
    };
  const ms = parseInstant(row.timestamp)?.getTime() ?? null;
  return ms === null ? { ms, reason: "커서 행에 시각이 없습니다" } : { ms, reason: "" };
}

export function CaseQuickRanges() {
  const runId = useAppStore((s) => s.route.runId);
  // The case's days are its timeline events' days: only the timeline listing selects exactly them
  // (files, documents, artifacts … filter on their own row times, which the timeline may leave out).
  const onTimeline = useAppStore((s) => s.route.collection === "timeline");
  const { timezone } = useTimezone();
  const from = useFilterStore((s) => s.filters.from);
  const to = useFilterStore((s) => s.filters.to);
  const familyFiltered = useFilterStore((s) => Boolean(s.filters.family?.length));
  const patch = useFilterStore((s) => s.patchFilters);
  // The grid's cursor row: only while the grid still names it (an empty list clears the key but
  // keeps the last row object, which may belong to another case).
  const focusedRow = useGridLocalStore((s) =>
    s.focusedRowKey !== null && s.focusedRow?.rowKey === s.focusedRowKey ? s.focusedRow : null,
  );
  // Count instants across the case, excluding zone-undetermined wall clocks.
  // A range changes only the time bounds; it does not clear the other list conditions.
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
  // The applied cursor range: around the instant it was applied to (kept while the narrowed list
  // moves the cursor to another row), or around the live cursor (a reloaded URL — then that instant
  // becomes the anchor, so moving the cursor later still leaves the press clearing it). Pressing it
  // clears it; any other span narrows around the live cursor.
  const applied = [appliedCursorMs, cursor.ms]
    .flatMap((at) => (at === null ? [] : CURSOR_SPANS.map((span) => ({ at, span }))))
    .find(({ at, span }) => isRange(from, to, cursorRange(at, span.ms)));
  const appliedAt = applied?.at ?? null;
  useEffect(() => {
    if (appliedAt !== null) appliedCursorMs = appliedAt;
  }, [appliedAt]);
  if (!runId) return null;
  const { ranges, days, unit } = caseRanges(histogram.data, timezone);
  // Pressed while the range is this one; a second press clears the range.
  const toggle = (range: { from: string; to: string }) =>
    isRange(from, to, range)
      ? patch({ from: undefined, to: undefined })
      : patch({ from: range.from, to: range.to });
  const elsewhere = applied && applied.at !== cursor.ms ? applied.at : null;

  const undetermined = histogram.data?.zone_undetermined_events ?? 0;
  let rangeBody: ReactNode;
  if (!onTimeline)
    rangeBody = (
      <span className="filter-empty">
        사건 기간 빠른 범위(사건 전체·날짜별)는 타임라인 목록에서 씁니다 — 타임라인 이벤트의 시각으로 센
        범위라 이 목록의 행 시각과 맞지 않습니다.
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
          시간대가 정해지지 않은 현지 시각 {n(undetermined)}건은 시간 범위에 들지 않습니다(위 건수에서
          뺐습니다).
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
                    ? `${cursorLabel(elsewhere, timezone)} ${span.label} 적용 중 — 누르면 풉니다`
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
