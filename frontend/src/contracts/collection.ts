/**
 * Collection contract (S0, console-redesign plan §5).
 *
 * A collection is one node of the navigation tree that renders in the single
 * DataGrid. Every collection is addressed by a stable id that also appears in
 * the URL (`#/case/{runId}/{collectionId}`), and is served by one API that
 * supports offset/limit paging so the grid never loads a whole output file.
 */

import type { RowRef } from "./rowRef";

export type CollectionId =
  | "intake"
  | "search"
  | "files"
  | "docs"
  | "artifacts"
  | "timeline"
  | "indicators"
  | "review"
  | "outputs"
  /** Analysis jobs (plan analysis-workbench-p1 §4): `#/case/{run}/analysis/{kind}?id=`. */
  | "analysis"
  /** 처리 stage page (runs + analysis cards, console-ia §3): `#/case/{run}/process[/{node}]`. */
  | "process"
  /** 통합 보기 (axiom-adoption §3.2): `#/case/{run}/explore/derived/{table}` (people, devices, paths …). */
  | "derived"
  /** WHY: artifact rows grouped by user/action (`#/case/{run}/explore/user-activity/{category}`). */
  | "user-activity"
  /** WHY: registry install-state artifact rows joined with execution traces (`#/case/{run}/explore/installed-programs`). */
  | "installed-programs"
  /** 레지스트리 탐색기 (r4 §2.2): `#/case/{run}/explore/registry/{hive}?key=` — its own pane, no grid. */
  | "registry";

/** Artifact kinds nest under "artifacts" (one child node per kind). */
export interface CollectionRef {
  id: CollectionId;
  /** Artifact kind (e.g. "eventlog") when id === "artifacts"; undefined = all kinds. */
  kind?: string;
  /** Review status filter when id === "review". */
  status?: ReviewStatus;
  /**
   * Artifact category (features/tree/categories.ts id) when id === "artifacts"
   * and no kind is set: the grid shows every kind of that category
   * (`kindsForCategory`). Route: `#/case/{run}/artifacts?category=<id>`.
   */
  category?: string;
  /**
   * Analysis job whose result rows the grid shows (id === "analysis"; `kind` is then the
   * job's API kind, e.g. "carve", which picks the columns).
   */
  analysisId?: string;
  /**
   * 파일 시스템 탐색기 folder (id === "files"; `""` = volume root): the listing pages only that folder
   * (`GET /files?path_prefix=`), its whole subtree with `recursive`.
   */
  dir?: string;
  recursive?: boolean;
  /** fs-tree special node of the files listing (`GET /files?special=`). */
  special?: string;
}

/**
 * One column header filter (URL `cf=`, router.ts). `op` ":" = contains (text) or
 * `from..to` (time columns); ">" = minimum (inclusive); "<" = maximum (inclusive).
 */
export interface ColumnFilter {
  /** Grid column id (ColumnSpec.id, e.g. "path", "size", "f:run_count"). */
  col: string;
  op: ":" | ">" | "<";
  value: string;
}

export const MAIL_CATEGORY = "mail";

export function sortsAcrossKinds(ref: { kind?: string; category?: string }): boolean {
  return !ref.kind && ref.category === MAIL_CATEGORY;
}

/** Server sort key: `timestamp` or `details.<name>`; URL `sort=<key>:<order>`. */
export interface ServerSort {
  key: string;
  order: "asc" | "desc";
}

/** `sort` object of an artifacts response (plan artifact-columns §4.1). */
export interface ServerSortState extends ServerSort {
  status: "ready" | "building" | "unsupported";
  /** 0..1 while building. */
  progress: number;
  reason?: string;
}

export type ReviewStatus = "relevant" | "needs-review" | "excluded" | "include-in-report";

/**
 * Exact record-field filters the artifacts API applies server-side (`browser=`, `service=`,
 * repeated; r2 console fix M2): `details.browser` / `details.service` equal one of the values.
 */
export const RECORD_FIELD_KEYS = ["browser", "service"] as const;
export type RecordFieldKey = (typeof RECORD_FIELD_KEYS)[number];
export type RecordFieldFilters = Partial<Record<RecordFieldKey, string[]>>;

/** Korean name of a record-field filter (chips, filter status line). */
export const RECORD_FIELD_LABELS: Readonly<Record<RecordFieldKey, string>> = {
  browser: "브라우저",
  service: "앱",
};

/** True when any record-field filter has a value. */
export function hasRecordFields(fields: RecordFieldFilters | undefined): boolean {
  return RECORD_FIELD_KEYS.some((key) => (fields?.[key]?.length ?? 0) > 0);
}

/** Stable text form of record-field filters (cache / selection keys); "" when none. */
export function recordFieldsKey(fields: RecordFieldFilters | undefined): string {
  return RECORD_FIELD_KEYS.filter((key) => fields?.[key]?.length)
    .map(
      (key) =>
        `${key}=${[...(fields?.[key] ?? [])]
          .sort()
          .map((value) => value.replace(/[%&,]/g, encodeURIComponent))
          .join(",")}`,
    )
    .join("&");
}

/** Server-side query the grid sends; the hook maps it to the collection's API. */
export interface CollectionQuery {
  // WHY: Only the review grid in report mode needs the extra fields for tagged evidence.
  reviewReport?: boolean;
  ref: CollectionRef;
  offset: number;
  limit: number;
  /** Free text applied server-side where supported (path_contains / FTS), else client-side. */
  text?: string;
  extension?: string[];
  /** Server-side path substring (artifacts path_contains); wins over the single-token text. */
  pathContains?: string;
  /** Inclusive ISO range on the row timestamp (server-side only where an API supports it, else client). */
  timeRange?: { from?: string; to?: string };
  reviewStatus?: ReviewStatus[];
  tags?: string[];
  /** Artifact types; the artifacts API filters them server-side (`artifact_type=`, repeated). */
  artifactTypes?: string[];
  /** Event-log channels; the artifacts API filters them server-side (`channel=`, repeated, exact). */
  channels?: string[];
  /** Event-log channel groups (`channel_group=`, repeated; the 이벤트 로그 channel nodes). */
  channelGroups?: string[];
  /** 특이사항 rule ids (`flag=`, repeated) and minimum grade (`flag_grade=`), server-side (plan §3.1). */
  flags?: string[];
  flagGrade?: "A" | "B" | "C";
  /** Exact record-field filters (`browser=` / `service=`), artifacts server-side only. */
  fields?: RecordFieldFilters;
  /**
   * Analysis rows: exact `details` filters the rows API applies (R3 §3.3: `source=`,
   * `signature_kind=`, `recovery_method=`, `in_use=` (`true` / `false`, exact boolean)), key →
   * accepted values.
   */
  detailFilters?: Record<string, string[]>;
  /**
   * WHY: The listing API schema uses repeated query parameters for lists and scopes `geo` to
   * artifacts and `family` to timeline. Shared parameters are `from`, `to`, `weekday`, `hours`,
   * `offhours`, `tz`, `partial` and `content` (r4 §2.3).
   */
  rowConditions?: Record<string, string | string[]>;
  /** Navigation category (tree) filter; interpreted by the collection. */
  category?: string;
  /**
   * Server-side sort (artifacts of exactly one kind; `GET /artifacts?sort=&order=`).
   * Other collections sort their loaded rows on the client and never send this.
   */
  sort?: ServerSort;
  /** Search-collection only. */
  search?: {
    /** The searches shown together (one chip each); a scan request sends them as its keywords. */
    keywords: string[];
    /** `all`: only rows every search matches (index searches). Default `any`. */
    combine?: "any" | "all";
    mode: "exact" | "fuzzy" | "regex";
    /** Edit distance for `mode: "fuzzy"` (0-2, the server's `fuzzy_distance`). */
    fuzzyDistance?: number;
    sources?: string[];
    /** The search options' extensions (bare, no dot); intersected with the grid's `extension`. */
    extensions?: string[];
    pathContains?: string;
    proximityWindow?: number;
    ocr?: boolean;
    keywordPacks?: string[];
    hideKnownGood?: boolean;
    hideHashLists?: string[];
    /** WHY: evidence times are stored in UTC. The zone a date in a `time:` condition is read in (the display zone). */
    tz?: string;
  };
}

/**
 * Normalised row every collection must produce. Columns may add any extra
 * fields under `fields`, but these keys are what the viewer, the review
 * actions and the URL need.
 */
export interface GridRow {
  /** Stable and unique within a run: `${collection}[:${kind}]:${locator}` — see RowRef. */
  rowKey: string;
  ref: RowRef;
  /** Primary label (file name, event summary, keyword hit…). */
  title: string;
  /** Evidence path shown in the path column and sent to the viewer. */
  sourcePath: string | null;
  timestamp: string | null;
  artifactType: string | null;
  provider: string | null;
  sha256: string | null;
  reviewStatus: ReviewStatus | null;
  tags: string[];
  /** Collection-specific columns (already JSON-safe, hoisted profiles expanded by the API). */
  fields: Record<string, unknown>;
}
