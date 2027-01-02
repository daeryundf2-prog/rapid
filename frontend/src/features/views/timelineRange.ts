/**
 * Timeline overview strip model (fe-audit A1/A2). Pure: the bars of the strip above the
 * timeline grid (the whole span, or the zoomed range at a finer unit), range pan / zoom-out
 * steps, a window around an instant, and the time a user types to jump to.
 *
 * Ranges are inclusive `[fromMs, toMs]` like the filter bar's `from`/`to` (histogram
 * `rangeOf`: `to` = last bar end − 1 ms). Day bars and typed times follow the console's display
 * zone (`tz`), like the grid's 시각 column.
 */

import { fractionDigits, startOfDayMs, type TimezoneChoice, wallClockToMs } from "../../utils/time";
import { boundUnitMs } from "../filters/rowConditions";
import {
  type Granularity,
  nextDayStartMs,
  rebucket,
  type TimeBucket,
  type TimelineHistogramPayload,
} from "./histogram";

export interface MsRange {
  fromMs: number;
  toMs: number;
}

const MINUTE = 60_000;
/** Default window of "이 시각 전후" (palette, row command). */
export const AROUND_HALF_MS = 30 * MINUTE;
/** Zoom-out factor of one `-` step. */
const ZOOM_OUT = 3;

function parseMs(value: string | null | undefined): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

/** The span the histogram covers (first bucket start .. last bucket end − 1 ms). */
export function extentOf(payload: TimelineHistogramPayload): MsRange | null {
  const { buckets } = rebucket(payload, "native");
  const first = buckets[0];
  const last = buckets.at(-1);
  return first && last ? { fromMs: first.startMs, toMs: last.endMs - 1 } : null;
}

/** WHY: An open timestamp bound takes the edge of the measured evidence extent. */
export function rangeFromBounds(
  from: string | undefined,
  to: string | undefined,
  extent: MsRange | null,
): MsRange | null {
  const fromMs = parseMs(from) ?? (to ? extent?.fromMs : undefined);
  const end = parseMs(to);
  const toMs = end !== null && to ? end + boundUnitMs(to) - 1 : from ? extent?.toMs : undefined;
  return fromMs === undefined || toMs === undefined || toMs < fromMs ? null : { fromMs, toMs };
}

/** WHY: Padded bars can exceed the timestamp scope of their counts; clip before opening rows. */
export function clipBuckets(buckets: TimeBucket[], range: MsRange | null): TimeBucket[] {
  if (!range) return buckets;
  return buckets
    .filter((b) => b.endMs > range.fromMs && b.startMs <= range.toMs)
    .map((b) => ({
      ...b,
      startMs: Math.max(b.startMs, range.fromMs),
      endMs: Math.min(b.endMs, range.toMs + 1),
    }));
}

export function clipToPlot(buckets: TimeBucket[], data: TimelineHistogramPayload): TimeBucket[] {
  const start = parseMs(data.plot_start);
  const end = parseMs(data.plot_end);
  if (start === null || end === null) return buckets;
  // WHY: A fractional last millisecond can contain a timestamp; drilldown retains the exact edge.
  const toMs = fractionDigits(data.plot_end).length > 3 ? end : end - 1;
  return clipBuckets(buckets, { fromMs: start, toMs });
}

/** Most bars a zoomed range is padded to (an absurdly fine server unit keeps its own buckets). */
const MAX_RANGE_BARS = 2000;

/**
 * Bars of the strip. Without a range: the whole timeline (`payload` = the run's histogram) in
 * hour bars up to 3 days when the server buckets are ≤ 1 h, else day bars on display-zone
 * midnights (the grid's zone), empty bars kept so the axis stays linear; spans past ~13 months
 * keep the server buckets. With a range, `payload` is the histogram of that window
 * (`GET …/timeline-histogram?from=&to=`, finer server buckets): its unit, laid over the whole
 * range (the server stops at the last event's bucket), so the axis spans what the header names.
 */
export function stripBars(
  payload: TimelineHistogramPayload,
  range: MsRange | null,
  extent: MsRange | null,
  tz: TimezoneChoice,
): { granularity: Granularity; buckets: TimeBucket[] } {
  if (range) return { granularity: "native", buckets: clipBuckets(rangeBars(payload, range), range) };
  if (!extent) return { granularity: "day", buckets: [] };
  return rebucket(payload, "auto", tz);
}

/** The window histogram's buckets, with empty bars of the same unit from `fromMs` through `toMs`. */
function rangeBars(payload: TimelineHistogramPayload, range: MsRange): TimeBucket[] {
  const native = rebucket(payload, "native").buckets;
  const inRange = native.filter((bucket) => bucket.endMs > range.fromMs && bucket.startMs <= range.toMs);
  const anchor = inRange[0];
  const size = anchor ? anchor.endMs - anchor.startMs : (payload.bucket_seconds ?? 0) * 1000;
  if (!(size > 0) || (range.toMs - range.fromMs) / size > MAX_RANGE_BARS) return inRange;
  const origin = anchor ? anchor.startMs : range.fromMs;
  const first = origin - Math.ceil((origin - range.fromMs) / size) * size;
  const buckets: TimeBucket[] = [];
  for (let at = first; at <= range.toMs; at += size)
    buckets.push({ startMs: at, endMs: at + size, count: 0 });
  for (const bucket of inRange) {
    const slot = buckets[Math.round((bucket.startMs - first) / size)];
    if (slot) slot.count += bucket.count;
  }
  return buckets;
}

/** WHY: evidence: the same-width range before (−1) or after (+1), or null when no evidence lies that way. */
export function panRange(range: MsRange, direction: -1 | 1, extent: MsRange): MsRange | null {
  const width = range.toMs - range.fromMs;
  let fromMs = range.fromMs + direction * (width + 1);
  fromMs = Math.min(Math.max(fromMs, extent.fromMs), Math.max(extent.toMs - width, extent.fromMs));
  // WHY: a typed range can be outside the evidence extent, and clamping it there must not reverse the move.
  if (direction * (fromMs - range.fromMs) <= 0) return null;
  return { fromMs, toMs: fromMs + width };
}

/** Three times the width around the same centre; null when that covers the whole extent (= clear). */
export function zoomOutRange(range: MsRange, extent: MsRange): MsRange | null {
  const grow = ((range.toMs - range.fromMs + 1) * (ZOOM_OUT - 1)) / 2;
  const fromMs = Math.max(extent.fromMs, Math.floor(range.fromMs - grow));
  const toMs = Math.min(extent.toMs, Math.ceil(range.toMs + grow));
  return fromMs <= extent.fromMs && toMs >= extent.toMs ? null : { fromMs, toMs };
}

export function windowAround(ms: number, halfMs: number = AROUND_HALF_MS): MsRange {
  return { fromMs: ms - halfMs, toMs: ms + halfMs - 1 };
}

export function toIsoBounds(range: MsRange): { from: string; to: string } {
  const from = new Date(range.fromMs).toISOString();
  const to = new Date(range.toMs).toISOString();
  // WHY: Numeric ranges include their last millisecond; other fractional timestamps are exact on the wire.
  return { from, to: to.endsWith(".999Z") && from !== to ? to : to.replace(/Z$/, "999Z") };
}

export interface JumpTime {
  ms: number;
  /** A date alone means the whole day (display zone); a clock time means "around this instant". */
  precision: "day" | "minute";
}

const JUMP_PATTERN = /^(\d{4})[-./](\d{1,2})[-./](\d{1,2})(?:[ T](\d{1,2})(?::(\d{2}))?(?::(\d{2}))?)?$/;

/**
 * `2026-04-18`, `2026-04-18 14`, `2026.4.18 14:30`, `2026-04-18T14:30:05` read in the display
 * zone (the zone the grid shows); else null (2월 30일, 25시, a time the zone skips).
 */
export function parseJumpTime(text: string, tz: TimezoneChoice): JumpTime | null {
  const match = JUMP_PATTERN.exec(text.trim());
  if (!match) return null;
  const [, y, mo, d, h, mi, s] = match.map((part) => (part === undefined ? undefined : Number(part)));
  if (y === undefined || mo === undefined || d === undefined) return null;
  if (h === undefined) {
    const day = wallClockToMs(tz, y, mo, d) ?? wallClockToMs(tz, y, mo, d, 12);
    return day === null ? null : { ms: startOfDayMs(day, tz), precision: "day" };
  }
  const ms = wallClockToMs(tz, y, mo, d, h, mi ?? 0, s ?? 0);
  return ms === null ? null : { ms, precision: "minute" };
}

/** The range a typed time opens: its day, or ±30 min around the instant. */
export function jumpRange(jump: JumpTime, tz: TimezoneChoice = "local"): MsRange {
  return jump.precision === "day"
    ? { fromMs: jump.ms, toMs: nextDayStartMs(jump.ms, tz) - 1 }
    : windowAround(jump.ms);
}
