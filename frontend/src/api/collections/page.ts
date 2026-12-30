// Collection fetchers for the single DataGrid (console-redesign S3).
//
// Each fetcher returns a RawPage: raw API rows plus the paging/backend facts the
// grid footer shows. Mapping raw rows to GridRow lives in
// features/grid/columns/<collection>.ts so the API layer stays shape-agnostic.

import type { ServerSortState } from "../../contracts/collection";

export type RawRow = Record<string, unknown>;

export interface TimelineHistogramRow {
  time: number | "out_of_range" | "unconfirmed" | "unparsed";
  partial: boolean;
}

/** WHY: provenance: what gave the rows of a search and what it left out; it stays with the page, which a later visit shows again. */
export interface SearchAnswer {
  readonly backend: "index" | "scan";
  readonly warnings: readonly string[];
  readonly outOfTime?: boolean;
  readonly scanReason: string | null;
  readonly indexFailure: "none" | "corrupt" | null;
}

export interface RawPage {
  searchAnswer?: SearchAnswer;
  histogramRows?: TimelineHistogramRow[];
  rows: RawRow[];
  /** null when the backend cannot tell (never for the paged JSON outputs). */
  total: number | null;
  reviewMarksTruncated?: boolean;
  indexBuild?: string;
  indexRequestedAt?: number;
  confirmedTotal?: number | null;
  offset: number;
  backend: string;
  truncated: boolean;
  elapsedMs: number;
  /** More rows exist after this page (needed when `total` is null). */
  hasMore?: boolean;
  /** Rows scanned by a server-side filter. */
  scanned?: number;
  /** WHY: recorded evidence rows the result files no longer give; what they held is unknown. */
  unreadableRows?: number;
  /** WHY: rows left out only because their timestamp names no zone, so nothing decides whether it lies in the asked range. */
  timeUndecidedRows?: number;
  /** Artifact kinds the page was drawn from when a category restricted them (category nodes). */
  kinds?: string[];
  artifactKindStarts?: ReadonlyMap<string, number>;
  /** Server sort state of a sorted artifacts page (building pages have no rows yet). */
  sort?: ServerSortState;
  /** Page-level facts beyond paging (files: `ntfs_join`, plan analysis-workbench-p1 §3.3). */
  meta?: Record<string, unknown>;
}

export const enc = encodeURIComponent;

export function now(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}

export function asRows(value: unknown): RawRow[] {
  return Array.isArray(value) ? (value as RawRow[]) : [];
}

export function timeUndecided(...blocks: ({ time_undecided_rows?: unknown } | undefined)[]) {
  const rows = blocks.reduce((sum, block) => sum + (asNumber(block?.time_undecided_rows) ?? 0), 0);
  return rows ? { timeUndecidedRows: rows } : {};
}

export function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}
