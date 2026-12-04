/**
 * WHY: A past case needs ranges anchored to its evidence timestamps, not the current clock.
 * Reuse the intake overview's display-zone bins, preserving exact timestamps when the histogram
 * buckets cross a calendar boundary.
 */

import { formatTimestamp, minuteBound, type TimezoneChoice, zoneShort } from "../../utils/time";
import { type Activity, type ActivityBar, activityBars } from "../dashboard/overviewModel";
import type { TimelineHistogramPayload } from "../views/histogram";
import { timeWindow } from "./rowConditions";

export interface QuickRange {
  id: string;
  label: string;
  detail: string;
  from: string;
  to: string;
  count: number;
}

export interface CaseRanges {
  ranges: QuickRange[];
  /** WHY: Raw histogram ranges can cross local midnight and do not represent calendar-day timestamps. */
  days: QuickRange[];
  total: number;
  unit: Activity["unit"];
}

const UNIT_WORD: Record<Activity["unit"], string> = { day: "날", month: "달", range: "구간" };

/**
 * WHY: The server interprets a minute- or second-precision upper bound as the whole unit.
 * Preserve the exclusive end of the timestamp span; rounding an odd-width bucket to minutes
 * would pull timestamps from neighboring buckets or drop fractions of its final second.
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
 * WHY: Minute rounding stretches the requested window beyond the cursor timestamp's exact offset.
 */
export function cursorRange(atMs: number, spanMs: number): { from: string; to: string } {
  return { from: new Date(atMs - spanMs).toISOString(), to: new Date(atMs + spanMs).toISOString() };
}

/** WHY: Use the UTC offset at the cursor timestamp so repeated wall-clock times stay distinguishable. */
export function cursorLabel(atMs: number, tz: TimezoneChoice): string {
  const date = new Date(atMs);
  return `${formatTimestamp(date, tz, { precision: "second" }).slice(5)} ${zoneShort(tz, date)}`;
}

/**
 * WHY: The timestamp format controls which rows are included: `14:59Z` covers the whole minute,
 * while `14:59:00.000Z` does not. Compare the effective exclusive ends.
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
