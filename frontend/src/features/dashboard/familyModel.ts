/**
 * 계열 개요 model (craft-study S1): one small multiple per artifact family over the case's common
 * date axis, from `GET …/timeline-histogram?group=kind` (per-bucket counts keyed by family: an
 * artifact event's `details.kind`, files / docs as themselves). Rows are sorted by event count; the
 * run tree names them and lists the families with no result.
 */

import type { ReviewMapMark } from "../../api/caseDb";
import type { RunTree, TreeNode } from "../../api/runs";
import type { TimezoneChoice } from "../../utils/time";
import type { TimelineHistogramPayload } from "../views/histogram";
import { type Activity, type ActivityBar, activityBars } from "./overviewModel";

/** `by_source` key of events past the families the server names (its top rows). */
export const OTHER_FAMILY = "__other__";

/** Verdicts counted per family (the glyph order of the grid). */
export const FAMILY_VERDICTS = ["relevant", "needs-review", "excluded", "bookmark"] as const;
export type FamilyVerdict = (typeof FAMILY_VERDICTS)[number];

export interface FamilyRow {
  key: string;
  label: string;
  count: number;
  /** Events per axis bar (same length as `axis`). */
  bars: number[];
  /** The axis bar with the most events of this family. */
  peak: number;
  /** The family's busiest server bucket ("가장 붐빈 시각"): exclusive end. */
  busiest: { startMs: number; endMs: number; count: number } | null;
  /** Where "이 계열만" goes; null for 기타 계열 / a family the tree does not list. */
  open: { collection: "artifacts"; kind: string } | { collection: "files" | "docs" } | null;
  /** Verdicts on this family's rows (case-DB marks on its artifact / file / document rows). */
  verdicts: Record<FamilyVerdict, number>;
}

export interface FamilyOverview {
  unit: Activity["unit"];
  axis: ActivityBar[];
  rows: FamilyRow[];
  /** Tree families with no record ("결과 없는 계열"). */
  empty: string[];
  /** Tree families with records but no timed event (not on the axis, nor folded into 기타 계열). */
  untimed: string[];
  /** Family keys the server folded into 기타 계열 (`other_sources`). */
  other: ReadonlySet<string>;
}

/**
 * The family of a timeline event, as the server's `group=kind` histogram keys it
 * (timeline_hist.py `event_family`): an artifact event's `details.kind`, else the source (a
 * document's `details.kind` is its file type, not a family).
 */
export function eventFamily(event: {
  source?: string;
  event_type?: string;
  details?: Record<string, unknown>;
}): string {
  const source = event.source || event.event_type || "unknown";
  const kind = source === "artifacts" ? event.details?.kind : undefined;
  return typeof kind === "string" && kind.trim() ? kind.trim() : source;
}

/** The event belongs to the row: its family, or for 기타 계열 any family folded into it. */
export function inFamily(
  event: Parameters<typeof eventFamily>[0],
  key: string,
  other: ReadonlySet<string>,
): boolean {
  const family = eventFamily(event);
  return key === OTHER_FAMILY ? other.has(family) : family === key;
}

function parseMs(value: string | null | undefined): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

function kindNodes(tree: RunTree | undefined): TreeNode[] {
  const out: TreeNode[] = [];
  const walk = (nodes: readonly TreeNode[] | undefined) => {
    for (const node of nodes ?? []) {
      if (node.collection === "artifacts" && node.kind) out.push(node);
      else walk(node.children);
    }
  };
  walk(tree?.nodes);
  return out;
}

const FIXED_LABELS: Record<string, string> = { files: "파일", docs: "문서", [OTHER_FAMILY]: "기타 계열" };

/** The verdict a mark shows (bookmark: the 북마크 tag without a verdict), else null. */
function markVerdict(mark: ReviewMapMark): FamilyVerdict | null {
  if (mark.status === "relevant" || mark.status === "needs-review" || mark.status === "excluded")
    return mark.status;
  if (mark.status === "not-relevant") return "excluded";
  return mark.tags.some((tag) => tag === "북마크" || tag === "bookmark") ? "bookmark" : null;
}

/** The family key of a mark's row: its artifact kind, or files / docs; null for other lists (timeline). */
function markFamily(mark: ReviewMapMark): string | null {
  if (mark.collection === "artifacts") return mark.kind || null;
  if (mark.collection === "files" || mark.collection === "docs") return mark.collection;
  return null;
}

export function familyOverview(
  payload: TimelineHistogramPayload | undefined,
  tz: TimezoneChoice,
  tree: RunTree | undefined,
  marks: readonly ReviewMapMark[] | undefined,
): FamilyOverview {
  const activity = activityBars(payload, tz);
  const axis = activity.bars;
  const kinds = kindNodes(tree);
  const labelOf = new Map(kinds.map((node) => [node.kind as string, node.label]));
  const totals = new Map<string, { bars: number[]; busiest: FamilyRow["busiest"] }>();
  let bar = 0;
  for (const bucket of payload?.buckets ?? []) {
    const startMs = parseMs(bucket.start);
    const endMs = parseMs(bucket.end);
    if (startMs === null || endMs === null || !bucket.count) continue;
    while (bar < axis.length - 1 && startMs >= (axis[bar] as ActivityBar).endMs) bar += 1;
    for (const [key, count] of Object.entries(bucket.by_source ?? {})) {
      if (!count) continue;
      let entry = totals.get(key);
      if (!entry) {
        entry = { bars: axis.map(() => 0), busiest: null };
        totals.set(key, entry);
      }
      entry.bars[bar] = (entry.bars[bar] ?? 0) + count;
      if (!entry.busiest || count > entry.busiest.count) entry.busiest = { startMs, endMs, count };
    }
  }
  const other: ReadonlySet<string> = new Set(payload?.other_sources ?? []);
  const verdicts = new Map<string, Record<FamilyVerdict, number>>();
  for (const mark of marks ?? []) {
    const own = markFamily(mark);
    const family = own !== null && other.has(own) ? OTHER_FAMILY : own;
    const verdict = markVerdict(mark);
    if (!family || !verdict) continue;
    let counts = verdicts.get(family);
    if (!counts) {
      counts = { relevant: 0, "needs-review": 0, excluded: 0, bookmark: 0 };
      verdicts.set(family, counts);
    }
    counts[verdict] += 1;
  }
  const rows: FamilyRow[] = [...totals].map(([key, entry]) => {
    const count = entry.bars.reduce((sum, value) => sum + value, 0);
    const peak = entry.bars.reduce(
      (best, value, index) => (value > (entry.bars[best] ?? 0) ? index : best),
      0,
    );
    const open: FamilyRow["open"] =
      key === "files" || key === "docs"
        ? { collection: key }
        : labelOf.has(key)
          ? { collection: "artifacts", kind: key }
          : null;
    return {
      key,
      label: FIXED_LABELS[key] ?? labelOf.get(key) ?? key,
      count,
      bars: entry.bars,
      peak,
      busiest: entry.busiest,
      open,
      verdicts: verdicts.get(key) ?? { relevant: 0, "needs-review": 0, excluded: 0, bookmark: 0 },
    };
  });
  // Most events first; 기타 계열 (the families the server did not name) last.
  rows.sort((a, b) =>
    a.key === OTHER_FAMILY
      ? 1
      : b.key === OTHER_FAMILY
        ? -1
        : b.count - a.count || a.label.localeCompare(b.label, "ko"),
  );
  const empty = kinds.filter((node) => !node.count).map((node) => node.label);
  const untimed = kinds
    .filter((node) => node.count && !totals.has(node.kind as string) && !other.has(node.kind as string))
    .map((node) => node.label);
  return { unit: activity.unit, axis, rows, empty, untimed, other };
}
