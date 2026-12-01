/**
 * Quick time ranges anchored on the case's own events (craft-study S2), replacing 오늘 / 최근 1 ·
 * 7 · 30일 that ended at the clock: a past case (events 2026-10-18 … 26, opened on 11-29) got
 * nothing from "최근 7일". The ranges are 사건 전체 · 가장 붐빈 날 · 첫 / 마지막 활동 날, one chip
 * per active day, and 커서 ±5분 / ±1시간 / ±1일 around the grid's focused row.
 *
 * The days are the 날짜별 활동 days of the intake overview (`activityBars`: display-zone days, a
 * month past 62 days, the server buckets themselves when they cross a day). Day and month bounds
 * are minute bounds like every other range (`minuteBound`: a `to` covers its whole minute); odd
 * server buckets and the cursor spans are exact instants.
 */

import { formatTimestamp, minuteBound, type TimezoneChoice, zoneShort } from "../../utils/time";
import { type Activity, type ActivityBar, activityBars } from "../dashboard/overviewModel";
import type { TimelineHistogramPayload } from "../views/histogram";
import { timeWindow } from "./rowConditions";

export interface QuickRange {
  id: string;
  /** "사건 전체" · "가장 붐빈 날" · "10-22 (목)". */
  label: string;
  /** What the range covers: "10-18 (토) – 10-26 (일)" · "10-22 (목)"; "" for a day chip. */
  detail: string;
  from: string;
  to: string;
  /** Timeline events inside (from the histogram). */
  count: number;
}

export interface CaseRanges {
  /** 사건 전체 · 가장 붐빈 · 첫 활동 · 마지막 활동 (fewer when they coincide). */
  ranges: QuickRange[];
  /** One chip per day (month) with events; empty when the bars are raw server ranges. */
  days: QuickRange[];
  total: number;
  /** "range": the server buckets cross display-zone days, so there are no day presets. */
  unit: Activity["unit"];
}

const UNIT_WORD: Record<Activity["unit"], string> = { day: "날", month: "달", range: "구간" };

/**
 * Bounds of `[startMs, endMs)` with a `to` the server reads as covering exactly up to `endMs`:
 * the last minute (`…T14:59Z`) when both edges sit on a minute (display-zone days, months), else
 * the last second (`…T00:04:32Z`, the server's second-precision `to`) — a server bucket of odd
 * width (301 s) must neither pull in the seconds around it nor drop a fraction of its last second.
 */
function bounds(startMs: number, endMs: number): { from: string; to: string } {
  if (startMs % 60_000 === 0 && endMs % 60_000 === 0)
    return { from: minuteBound(startMs), to: minuteBound(endMs - 1) };
  return {
    from: new Date(startMs).toISOString(),
    to: `${new Date(endMs - 1).toISOString().slice(0, 19)}Z`,
  };
}

function barRange(id: string, label: string, bar: ActivityBar, withDetail = true): QuickRange {
  return {
    id,
    label,
    detail: withDetail ? bar.label : "",
    count: bar.count,
    ...bounds(bar.startMs, bar.endMs),
  };
}

/** Quick ranges of a case from its timeline histogram, read in the display zone `tz`. */
export function caseRanges(payload: TimelineHistogramPayload | undefined, tz: TimezoneChoice): CaseRanges {
  const activity = activityBars(payload, tz);
  const active = activity.bars.filter((bar) => bar.count > 0);
  const first = active[0];
  const last = active.at(-1);
  if (!first || !last || !activity.busiest) return { ranges: [], days: [], total: 0, unit: activity.unit };
  const word = UNIT_WORD[activity.unit];
  const ranges: QuickRange[] = [
    {
      id: "case",
      label: "사건 전체",
      detail: first === last ? first.label : `${first.label} – ${last.label}`,
      count: activity.total,
      ...bounds(first.startMs, last.endMs),
    },
  ];
  // One active day: 사건 전체 is that day already.
  if (first !== last) {
    ranges.push(barRange("busiest", `가장 붐빈 ${word}`, activity.busiest));
    ranges.push(barRange("first", `첫 활동 ${word}`, first));
    ranges.push(barRange("last", `마지막 활동 ${word}`, last));
  }
  const days =
    activity.unit === "range"
      ? []
      : active.map((bar) => barRange(`day:${bar.startMs}`, bar.label, bar, false));
  return { ranges, days, total: activity.total, unit: activity.unit };
}

export interface CursorSpan {
  id: string;
  label: string;
  ms: number;
}

export const CURSOR_SPANS: readonly CursorSpan[] = [
  { id: "5m", label: "±5분", ms: 5 * 60_000 },
  { id: "1h", label: "±1시간", ms: 3_600_000 },
  { id: "1d", label: "±1일", ms: 86_400_000 },
];

/**
 * `atMs` ± `spanMs` as exact instants, like the viewer's 타임라인 ±5분 pivot: a minute bound would
 * stretch "±5분" by up to a minute on each side.
 */
export function cursorRange(atMs: number, spanMs: number): { from: string; to: string } {
  return { from: new Date(atMs - spanMs).toISOString(), to: new Date(atMs + spanMs).toISOString() };
}

/** "10-22 14:03:27 KST": the cursor row's time in the display zone, its zone at that instant (DST). */
export function cursorLabel(atMs: number, tz: TimezoneChoice): string {
  const date = new Date(atMs);
  return `${formatTimestamp(date, tz, { precision: "second" }).slice(5)} ${zoneShort(tz, date)}`;
}

/**
 * The filter's range selects what `range` selects: the same start and the same exclusive end, each
 * `to` read at the precision it is written in (`14:59Z` covers the minute, `14:59:00.000Z` does not).
 */
export function isRange(
  from: string | undefined,
  to: string | undefined,
  range: { from: string; to: string },
): boolean {
  if (!from || !to) return false;
  const applied = timeWindow(from, to);
  const offered = timeWindow(range.from, range.to);
  return applied.from === offered.from && applied.until === offered.until;
}
