/**
 * Histogram model (S9, plan X15). Pure functions: re-bucket the server's
 * `timeline-histogram` buckets into hour/day bars, turn a bar selection into
 * an inclusive ISO range, and build category bars from the run tree or rows.
 */

import type { RunTree, TreeNode } from "../../api/runs";
import type { CollectionId, GridRow } from "../../contracts/collection";
import {
  formatTimestamp,
  startOfDayMs,
  type TimezoneChoice,
  tzOffsetMinutes,
  zoneShort,
} from "../../utils/time";

/** `GET /api/runs/{id}/timeline-histogram` (api/app/timeline_hist.py). */
export interface TimelineHistogramPayload {
  profile_version?: string;
  supports_histogram_rows?: boolean;
  /** Scope returned by servers predating per-row histogram membership. */
  legacyScope?: "whole" | "range";
  total_events: number;
  matched_events?: number;
  unconfirmed_events?: number;
  time_undecided_rows?: number;
  partial_events?: number;
  partial_input_kinds?: string[];
  inputs_partial?: boolean;
  plan_status?: string | null;
  out_of_range_count?: number;
  plot_start?: string | null;
  plot_end?: string | null;
  parsed_events: number;
  unparsed_events: number;
  bucket_seconds: number | null;
  bucket_count: number;
  range_start: string | null;
  range_end: string | null;
  max_bucket_count?: number;
  /** WHY: With `instants=1`, wall-clock timestamps without a known zone are counted here, not in the buckets. */
  zone_undetermined_events?: number;
  /** WHY: with `instants=1`, evidence days recorded without a time of day are counted here, not in the buckets. */
  date_only_events?: number;
  sources: Array<{ name: string; count: number }>;
  /** WHY: The `group=kind` schema retains folded artifact keys so `__other__` can be opened as a timeline filter. */
  group?: string;
  other_sources?: string[];
  buckets: Array<{
    index: number;
    start: string;
    end: string;
    count: number;
    by_source?: Record<string, number>;
  }>;
}

export type Granularity = "hour" | "day" | "native";
export type GranularityChoice = "auto" | Granularity;

export interface TimeBucket {
  startMs: number;
  endMs: number;
  count: number;
}

const HOUR = 3_600_000;
const DAY = 86_400_000;

/** Start of the next local date after a day boundary, accounting for the clock change. */
export function nextDayStartMs(at: number, tz: TimezoneChoice): number {
  const next = startOfDayMs(at + 26 * HOUR, tz);
  return next > at ? next : startOfDayMs(at + 48 * HOUR, tz);
}
/** Hour bars up to three days of span, day bars up to ~13 months; wider spans keep the server buckets. */
export const HOUR_SPAN_LIMIT = 3 * DAY;
export const DAY_SPAN_LIMIT = 400 * DAY;

function parseMs(value: string | null | undefined): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

/** Non-empty extent of the server buckets (padding buckets with 0 events are ignored). */
export function occupiedSpan(payload: TimelineHistogramPayload): { startMs: number; endMs: number } | null {
  let start: number | null = null;
  let end: number | null = null;
  for (const bucket of payload.buckets) {
    if (!bucket.count) continue;
    const s = parseMs(bucket.start);
    const e = parseMs(bucket.end);
    if (s === null || e === null) continue;
    if (start === null || s < start) start = s;
    if (end === null || e > end) end = e;
  }
  return start === null || end === null ? null : { startMs: start, endMs: end };
}

/** Auto granularity: hour for ≤ 3 days, day for ≤ 400 days, else the server's own buckets. */
export function chooseGranularity(payload: TimelineHistogramPayload): Granularity {
  const span = occupiedSpan(payload);
  const bucketMs = (payload.bucket_seconds ?? 0) * 1000;
  if (!span) return "day";
  const width = span.endMs - span.startMs;
  if (width <= HOUR_SPAN_LIMIT && bucketMs <= HOUR) return "hour";
  if (width <= DAY_SPAN_LIMIT && bucketMs <= DAY) return "day";
  return "native";
}

/**
 * Re-aggregate the server buckets into hour/day bars, from the first to the last non-empty bar
 * with gaps filled by zero bars so the axis stays linear. Day bars start at midnight of the
 * display zone `tz` (the grid's zone, like the 시간 개요 띠; a daylight-saving day is 23/25 h);
 * hour bars at whole UTC hours. A requested granularity finer than the server bucket, or a server
 * bucket that straddles a bar edge of the zone (UTC day buckets vs KST midnight), falls back to
 * the server buckets (they cannot be split; their span and click filter stay exact).
 */
export function rebucket(
  payload: TimelineHistogramPayload,
  choice: GranularityChoice = "auto",
  tz: TimezoneChoice = "UTC",
): { granularity: Granularity; buckets: TimeBucket[] } {
  let granularity: Granularity = choice === "auto" ? chooseGranularity(payload) : choice;
  const serverMs = (payload.bucket_seconds ?? 0) * 1000;
  const size = granularity === "hour" ? HOUR : granularity === "day" ? DAY : 0;
  if (size && serverMs > size) granularity = "native";
  if (granularity === "native" || !size) {
    const native: TimeBucket[] = [];
    for (const bucket of payload.buckets) {
      const s = parseMs(bucket.start);
      const e = parseMs(bucket.end);
      if (s !== null && e !== null) native.push({ startMs: s, endMs: e, count: bucket.count });
    }
    return { granularity: "native", buckets: trimEmpty(native) };
  }
  const slotOf = (ms: number) => (size === DAY ? startOfDayMs(ms, tz) : Math.floor(ms / size) * size);
  const nextOf = (at: number) => (size === DAY ? nextDayStartMs(at, tz) : at + size);
  const groups = new Map<number, TimeBucket>();
  for (const bucket of payload.buckets) {
    if (!bucket.count) continue;
    const s = parseMs(bucket.start);
    const e = parseMs(bucket.end);
    if (s === null || e === null) continue;
    const key = slotOf(s);
    const group = groups.get(key) ?? { startMs: key, endMs: nextOf(key), count: 0 };
    // A clock can fall back across midnight into yesterday. Both ends can then have
    // yesterday's label while lying outside yesterday's UTC interval. Only merge whole
    // source intervals contained in the exact bar that a click will open.
    if (s < group.startMs || e > group.endMs || slotOf(e - 1) !== key) return rebucket(payload, "native", tz);
    group.count += bucket.count;
    groups.set(key, group);
  }
  if (groups.size === 0) return { granularity, buckets: [] };
  const keys = [...groups.keys()];
  const first = Math.min(...keys);
  const last = Math.max(...keys);
  const buckets: TimeBucket[] = [];
  for (let at = first; at <= last; ) {
    const group = groups.get(at) ?? { startMs: at, endMs: nextOf(at), count: 0 };
    buckets.push(group);
    groups.delete(at);
    at = group.endMs;
  }
  // Every occupied interval must be reachable on this single, increasing UTC axis.
  if (groups.size) return rebucket(payload, "native", tz);
  return { granularity, buckets };
}

function trimEmpty(buckets: TimeBucket[]): TimeBucket[] {
  let start = 0;
  let end = buckets.length;
  while (start < end && !buckets[start]?.count) start += 1;
  while (end > start && !buckets[end - 1]?.count) end -= 1;
  return buckets.slice(start, end);
}

/** Inclusive ISO range covering bars a..b (any order): `to` = last bar end − 1 ms. */
export function rangeOf(
  buckets: readonly TimeBucket[],
  a: number,
  b: number,
): { from: string; to: string } | null {
  const lo = Math.max(0, Math.min(a, b));
  const hi = Math.min(buckets.length - 1, Math.max(a, b));
  const first = buckets[lo];
  const last = buckets[hi];
  if (!first || !last) return null;
  return { from: new Date(first.startMs).toISOString(), to: new Date(last.endMs - 1).toISOString() };
}

/**
 * Bar label in the display zone `tz`: day "2026-10-11", hour "10-11 14시" (a zone off the whole
 * hour: "10-11 14:30"), native "2026-10-11 14:00".
 */
export function bucketLabel(ms: number, granularity: Granularity, tz: TimezoneChoice = "UTC"): string {
  const minute = formatTimestamp(new Date(ms), tz, { precision: "minute" });
  if (granularity === "day") return minute.slice(0, 10);
  if (granularity === "hour") {
    const clock = minute.slice(11);
    return `${minute.slice(5, 10)} ${clock.endsWith(":00") ? `${clock.slice(0, 2)}시` : clock}`;
  }
  return minute;
}

/** "2026-10-11 00:00 ~ 2026-10-12 00:00 (KST): 3건" — a bar's span in the display zone. */
export function bucketAriaLabel(
  bucket: TimeBucket,
  granularity: Granularity,
  tz: TimezoneChoice = "UTC",
): string {
  const endpoint = (ms: number) =>
    ms % 60_000 === 0
      ? bucketLabel(ms, granularity === "day" ? "native" : granularity, tz)
      : formatTimestamp(new Date(ms), tz, { precision: ms % 1_000 === 0 ? "second" : "ms" });
  const from = endpoint(bucket.startMs);
  const to = endpoint(bucket.endMs);
  const startZone = zoneShort(tz, new Date(bucket.startMs));
  const endZone = zoneShort(tz, new Date(bucket.endMs));
  const span =
    startZone === endZone ? `${from} ~ ${to} (${startZone})` : `${from} ${startZone} ~ ${to} ${endZone}`;
  return `${span}: ${bucket.count.toLocaleString("ko-KR")}건`;
}

/** Explain changes in local clock time across the displayed bins. Counts stay on the UTC axis. */
export function clockChangeNote(buckets: readonly TimeBucket[], tz: TimezoneChoice): string {
  const first = buckets[0];
  if (!first || tz.toUpperCase() === "UTC") return "";
  let previous = tzOffsetMinutes(tz, new Date(first.startMs));
  const changes = new Set<string>();
  for (const bucket of buckets) {
    const offset = tzOffsetMinutes(tz, new Date(bucket.endMs));
    if (offset < previous) changes.add("현지 시각 반복");
    if (offset > previous) changes.add("현지 시각 건너뜀");
    previous = offset;
  }
  return [...changes].join(" · ");
}

/** One label under a bar axis: the bar it starts at and its text. */
export interface AxisTick {
  index: number;
  label: string;
}

/** Bars between two labels, smallest first (whole hours / days line up). */
const AXIS_STEPS = [1, 2, 3, 4, 6, 12, 24, 48, 96, 144, 288, 576];

/**
 * Labels under a bar axis in the display zone (the 시간 개요 띠 / histogram, replacing the two
 * end labels): at most `maxLabels`, every k-th bar with k from AXIS_STEPS. Day bars read
 * "10-18" (the year added when the bars cross one, month bars "2026-10"); finer bars sit on
 * clock-aligned slots (k-th hour of the day) and read "06시" / "06:30", a midnight reads its
 * date. Bars are assumed equal width (flex), so a label's place is index / bars.
 */
export function axisTicks(buckets: readonly TimeBucket[], tz: TimezoneChoice, maxLabels: number): AxisTick[] {
  const [head] = buckets;
  if (!head || maxLabels < 1) return [];
  const size = head.endMs - head.startMs;
  const need = Math.ceil(buckets.length / Math.floor(maxLabels));
  const step = AXIS_STEPS.find((candidate) => candidate >= need) ?? need;
  const texts = buckets.map((bucket) =>
    formatTimestamp(new Date(bucket.startMs), tz, { precision: "minute" }),
  );
  const seen = new Set<string>();
  const repeated = new Set<string>();
  for (const text of texts) {
    if (seen.has(text)) repeated.add(text);
    seen.add(text);
  }
  const years = new Set(texts.map((text) => text.slice(0, 4)));
  const out: AxisTick[] = [];
  if (size >= 20 * HOUR) {
    const monthly = size >= 28 * DAY;
    texts.forEach((text, index) => {
      if (index % step !== 0) return;
      const label = monthly ? text.slice(0, 7) : years.size > 1 ? text.slice(0, 10) : text.slice(5, 10);
      out.push({ index, label });
    });
    return out;
  }
  const sizeMinutes = Math.max(1, Math.round(size / 60_000));
  const minutesOf = (text: string) => Number(text.slice(11, 13)) * 60 + Number(text.slice(14, 16));
  // Bars off the zone's clock (UTC hours in a +05:30 / +05:45 zone, review P3-5) line up on
  // their own phase ("05:30", "06:30") instead of losing every label.
  const phase = texts[0] ? minutesOf(texts[0]) % sizeMinutes : 0;
  texts.forEach((text, index) => {
    const minutes = minutesOf(text) - phase;
    if (minutes < 0 || Math.floor(minutes / sizeMinutes) % step !== 0 || minutes % sizeMinutes !== 0) return;
    const label =
      minutes + phase === 0
        ? text.slice(5, 10)
        : text.endsWith(":00")
          ? `${text.slice(11, 13)}시`
          : text.slice(11, 16);
    out.push({
      index,
      label: repeated.has(text) ? `${label} ${zoneShort(tz, new Date(buckets[index]?.startMs ?? 0))}` : label,
    });
  });
  return out;
}

export const GRANULARITY_LABELS: Record<GranularityChoice, string> = {
  auto: "자동",
  hour: "시간 단위",
  day: "일 단위",
  native: "원본 버킷",
};

// --- category bars ----------------------------------------------------------

export interface CategoryBar {
  id: string;
  label: string;
  count: number;
  /** Artifact kind node (click opens that node). */
  kind?: string;
  /** Artifact type (click filters `types`). */
  artifactType?: string;
  /** File extension (click filters `ext`). */
  extension?: string;
}

function findNode(nodes: readonly TreeNode[], match: (node: TreeNode) => boolean): TreeNode | null {
  for (const node of nodes) {
    if (match(node)) return node;
    const hit = node.children ? findNode(node.children, match) : null;
    if (hit) return hit;
  }
  return null;
}

/** Kind nodes below the artifacts root (group nodes are flattened). */
function kindNodes(nodes: readonly TreeNode[]): TreeNode[] {
  const out: TreeNode[] = [];
  for (const node of nodes) {
    if (node.kind && !node.artifact_type) out.push(node);
    else if (node.children) out.push(...kindNodes(node.children));
  }
  return out;
}

const byCount = (a: CategoryBar, b: CategoryBar) => b.count - a.count || a.label.localeCompare(b.label);

/**
 * Artifact bars from GET /api/runs/{id}/tree: the artifacts root → one bar per
 * kind (click opens the kind node); a kind node → one bar per artifact_type.
 */
export function barsFromTree(tree: RunTree | undefined, kind: string | undefined): CategoryBar[] {
  if (!tree) return [];
  if (kind) {
    const node = findNode(tree.nodes, (n) => n.kind === kind && !n.artifact_type);
    return (node?.children ?? [])
      .filter((c) => c.artifact_type)
      .map((c) => ({
        id: c.id,
        label: c.artifact_type ?? c.label,
        count: c.count,
        artifactType: c.artifact_type,
      }))
      .sort(byCount);
  }
  const root = tree.nodes.find((n) => n.id === "artifacts" || (n.collection === "artifacts" && !n.kind));
  return kindNodes(root?.children ?? [])
    .map((n) => ({ id: n.id, label: n.label, count: n.count, kind: n.kind }))
    .sort(byCount);
}

function rowExt(row: GridRow): string {
  const field = row.fields.extension;
  if (typeof field === "string" && field) return field.replace(/^\.+/, "").toLowerCase();
  const match = /\.([A-Za-z0-9]{1,8})$/.exec(row.sourcePath ?? row.title);
  return match?.[1] ? match[1].toLowerCase() : "";
}

/** Bars over loaded rows: files by extension, other collections by artifact type. */
export function barsFromRows(rows: readonly GridRow[], collection: CollectionId | null): CategoryBar[] {
  const counts = new Map<string, number>();
  const byExtension = collection === "files";
  for (const row of rows) {
    const key = byExtension ? rowExt(row) : (row.artifactType ?? "");
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([key, count]): CategoryBar => {
      const label = key || (byExtension ? "(확장자 없음)" : "(유형 없음)");
      if (!key) return { id: `none`, label, count };
      return byExtension
        ? { id: `ext:${key}`, label: `.${key}`, count, extension: key }
        : { id: `type:${key}`, label, count, artifactType: key };
    })
    .sort(byCount);
}
