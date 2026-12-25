/**
 * Hash router (plan U6, console-ia §3): `#/case/{runId}/{stage}/{view}[/{sub}]?q=&row=&mode=`.
 *
 * Stages (the rail, Alt+1..5 (Ctrl+1..5 is browser tab switching)): intake · process · explore · review · report. Inside the
 * app a route is still addressed by its collection (the view the grid / pane shows); the
 * stage is derived from it (`stageOf`). URL shapes:
 *   intake  `#/case/{run}/intake`
 *   process `#/case/{run}/process[/{analysis node}]`
 *   explore `#/case/{run}/explore/{files|docs|artifacts|timeline|indicators|search|analysis}[/{kind}]`
 *           `#/case/{run}/explore/files?dir=/{folder}[&rec=1]` (파일 시스템 탐색기, `dir=/` = volume root)
 *           `#/case/{run}/explore/registry[/{hive id}]?key={key path}` (레지스트리 탐색기)
 *   review  `#/case/{run}/review/board[/{status}]`
 *   report  `#/case/{run}/report/outputs`
 * Legacy links `#/case/{run}/{collection}[/{sub}]` parse to the same route and are rewritten
 * to the stage form (`canonicalizeHash`, history replace).
 *
 * The hash is the single source of truth for "where am I": the store's
 * `route` slice is always `parseHash(location.hash)`. Navigation writes the
 * hash (push = new history entry, replace = same entry) and the store follows,
 * so back/forward, refresh and copied links all restore the same screen.
 *
 * `{sub}` is the artifact kind for `artifacts`, the analysis node kind for
 * `analysis` (with `id=<analysis_id>`) and the review status for `review`;
 * other collections ignore it. The `#token=` launch fragment is
 * not a route: it is captured by `captureLaunchToken()` and stripped while
 * any route that rides along in the same fragment is kept.
 */

import { captureFragmentToken } from "./api/client";
import {
  type CollectionId,
  type ColumnFilter,
  RECORD_FIELD_KEYS,
  type RecordFieldFilters,
  type RecordFieldKey,
  type ReviewStatus,
  type ServerSort,
  sortsAcrossKinds,
} from "./contracts/collection";
import { decodeRowRef, encodeRowRef, type RowRef } from "./contracts/rowRef";
import type { ViewerMode } from "./contracts/viewer";
import {
  normalizeContent,
  normalizeHours,
  normalizeWeekdays,
  parseGeo,
  WEEKDAY_IDS,
} from "./features/filters/conditionValues";

/** Workflow stages of the rail (console-ia §3), in rail order. */
export type Stage = "intake" | "process" | "explore" | "review" | "report";
export const STAGES: readonly Stage[] = ["intake", "process", "explore", "review", "report"];

export function isStage(value: string | null | undefined): value is Stage {
  return !!value && (STAGES as readonly string[]).includes(value);
}

/** Views of the explore stage (the data collections the grid shows). */
export const EXPLORE_VIEWS: readonly CollectionId[] = [
  "files",
  "docs",
  "artifacts",
  "timeline",
  "indicators",
  "search",
  "analysis",
  "derived",
  "user-activity",
  "installed-programs",
  "registry",
];

/** The stage a collection belongs to. */
export function stageOfCollection(collection: CollectionId | null | undefined): Stage {
  switch (collection) {
    case "process":
      return "process";
    case "review":
      return "review";
    case "outputs":
      return "report";
    case "intake":
    case null:
    case undefined:
      return "intake";
    default:
      return "explore";
  }
}

export function stageOf(route: Pick<Route, "collection">): Stage {
  return stageOfCollection(route.collection);
}

/**
 * Stages whose centre lists rows the viewer previews (visual-polish S9). 접수·처리·보고 are
 * two columns — left panel + page — and mount no viewer.
 */
export const VIEWER_STAGES: readonly Stage[] = ["explore", "review"];

export function stageHasViewer(stage: Stage): boolean {
  return VIEWER_STAGES.includes(stage);
}

export function stageHasPanel(stage: Stage): boolean {
  return stage !== "report";
}

/** Disabled reason of viewer commands on a stage without a viewer. */
export const NO_VIEWER_REASON = "이 단계에는 뷰어가 없습니다";

export interface Route {
  runId: string | null;
  collection: CollectionId | null;
  /** Artifact kind (collection === "artifacts") or analysis node kind (collection === "analysis"). */
  kind?: string;
  /** Analysis job shown by the analysis node, URL `id=` (collection === "analysis"). */
  analysisId?: string;
  // WHY: Switching to the draft must preserve row identity so the same collection and selection stay active.
  report?: boolean;
  /** Review status filter (collection === "review"). */
  status?: ReviewStatus;
  /** Free-text query (search collection: FTS keywords; elsewhere: grid filter). */
  q?: string;
  /** Row shown in the viewer. */
  row?: RowRef;
  /** Viewer mode for `row`. */
  mode?: ViewerMode;
  /** Filter bar (X19): time range start/end (ISO or `YYYY-MM-DDTHH:mm`), URL `from`/`to`. */
  from?: string;
  to?: string;
  /** Display timezone: "utc" | "local" | IANA name (X4), URL `tz=`. */
  tz?: string;
  /** Review-status chips, URL `status=a,b`. */
  statuses?: ReviewStatus[];
  /** Artifact types, URL `types=`. */
  types?: string[];
  /** Tags, URL `tags=`. */
  tags?: string[];
  /** Extensions without dot, URL `ext=`. */
  ext?: string[];
  /** Path-contains text, URL `path=`. */
  path?: string;
  /** Only rows that carry a review note, URL `note=1` (검토 › 메모 있음). */
  notes?: boolean;
  /** Explorer view over the collection (X12, S9), URL `view=`; absent = "columns". */
  view?: ExplorerView;
  /** Artifact category node (X11, S7; artifacts without a kind) or files category (`GET /files?category=`), or docs `matched` (일치만, plain `GET /docs`), URL `category=`. */
  category?: string;
  /** Server sort of one artifact kind, URL `sort=details.run_count:desc` (artifacts with a kind only). */
  sort?: ServerSort;
  /** Promoted record-field columns of one artifact kind, URL `cols=details.a,details.b`. */
  cols?: string[];
  /** Column header filters, URL `cf=` (grammar: `parseColumnFilters`). */
  cf?: ColumnFilter[];
  /** 특이사항 rule ids, URL `flag=` (repeated; viewer-families U-F4). */
  flags?: string[];
  /** 특이사항 minimum grade, URL `flag_grade=A|B|C`. */
  flagGrade?: "A" | "B" | "C";
  /** Exact record-field filters, URL `browser=` / `service=` (repeated; artifacts server-side). */
  fields?: RecordFieldFilters;
  /**
   * 파일 시스템 탐색기 (r4 §2.2): the selected folder relative to the volume root (`""` = root), URL
   * `dir=/<folder>` (files only). Present = the explorer pane is open and the grid lists that folder
   * (`GET /files?path_prefix=`).
   */
  dir?: string;
  /** With `dir`: the whole subtree instead of the folder's direct files, URL `rec=1`. */
  rec?: boolean;
  /** 파일 시스템 탐색기 special node (`GET /files?special=`), URL `special=` (files only). */
  special?: FsSpecial;
  /** 레지스트리 탐색기: selected key path (mount included), URL `key=` (registry only; `kind` = hive id). */
  key?: string;
  /** Weekdays of the row time (r4 §2.3), URL `wd=sat,sun` (`mon`..`sun`). */
  weekdays?: string[];
  /** Hour-of-day window `HH-HH` (wraps midnight), URL `hours=18-09`. */
  hours?: string;
  /** 업무 외 시간: hours OR weekdays (defaults 18-09 · sat,sun), URL `offhours=1`. */
  offhours?: boolean;
  /** 부분 결과 (parser error / truncation / decrypt failure rows), URL `partial=1`. */
  partial?: boolean;
  /** 콘텐츠 유형 ids, URL `content=document,image`. */
  content?: string[];
  /** Coordinate box `lat0,lon0,lat1,lon1` (map view cluster), URL `geo=`. */
  geo?: string;
  /**
   * WHY: Only the timeline schema accepts `family`; the URL keeps artifact `details.kind`
   * keys or the collection keys `files` and `docs` for other timeline events.
   */
  family?: string[];
}

/** fs-tree special nodes the files listing filters (`GET /files?special=`). */
export type FsSpecial = "orphan" | "unallocated" | "slack";
export const FS_SPECIALS: readonly FsSpecial[] = ["orphan", "unallocated", "slack"];

/** Collections whose `{sub}` is a kind with server sort / promoted columns (`sort=`, `cols=`). */
function hasKindSort(route: Pick<Route, "collection" | "kind">): boolean {
  return (route.collection === "artifacts" || route.collection === "analysis") && Boolean(route.kind);
}

/** Collections the server sorts as a whole (`sort=`): a kind's artifacts / analysis rows, the timeline. */
function hasServerSort(route: Pick<Route, "collection" | "kind" | "category">): boolean {
  return (
    hasKindSort(route) ||
    route.collection === "timeline" ||
    (route.collection === "artifacts" && sortsAcrossKinds(route))
  );
}

// --- column header filters (`cf=`) ----------------------------------------------
//
// Grammar (plan analysis-workbench-p1 §4, 구현 메모):
//   cf      = entry *( "," entry )
//   entry   = enc(col) op enc(value)
//   op      = ":" | ">" | "<"          ; ":" contains (text) or "from..to" (time), ">" min, "<" max
// `enc` is encodeURIComponent, so a column id or value never carries a raw "," ":" "<" ">";
// the FIRST operator after the column id splits the entry (browsers may percent-encode a
// raw "<" / ">" in the fragment as %3C / %3E, which is read back as the operator).
// Examples: `cf=path:foo,size>1000,timestamp:2025-01-01..2025-02-01`.

const CF_OPERATOR = /:|>|<|%3[ceCE]/;

/** Parse a `cf=` value (still URL-encoded) into column filters; malformed entries are dropped. */
export function parseColumnFilters(value: string): ColumnFilter[] {
  const out: ColumnFilter[] = [];
  for (const entry of value.split(",")) {
    const match = CF_OPERATOR.exec(entry);
    if (!match || match.index === 0) continue;
    const token = match[0].toLowerCase();
    const op: ColumnFilter["op"] = token === ":" ? ":" : token === ">" || token === "%3e" ? ">" : "<";
    const col = safeDecode(entry.slice(0, match.index)).trim();
    const raw = safeDecode(entry.slice(match.index + match[0].length));
    if (!col || /[<>%,]/.test(col) || raw.trim() === "") continue;
    out.push({ col, op, value: raw.trim() });
  }
  return out;
}

/** Serialise column filters for `cf=` (inverse of `parseColumnFilters`). */
export function serializeColumnFilters(filters: readonly ColumnFilter[]): string {
  return filters
    .filter((f) => f.col && f.value.trim() !== "")
    .map((f) => `${encodeURIComponent(f.col)}${f.op}${encodeURIComponent(f.value.trim())}`)
    .join(",");
}

/** `timestamp` or `details.<scalar key>` (plan artifact-columns §4.1). */
export function isServerSortKey(key: string): boolean {
  return key === "timestamp" || key === "flags" || /^details\.[^\s,:]+$/.test(key);
}

/** `key:order` -> ServerSort; order defaults to asc. Null when the key is not a server sort key. */
export function parseSortParam(value: string): ServerSort | null {
  const colon = value.lastIndexOf(":");
  const key = colon > 0 ? value.slice(0, colon) : value;
  const rawOrder = colon > 0 ? value.slice(colon + 1).toLowerCase() : "asc";
  if (!isServerSortKey(key) || (rawOrder !== "asc" && rawOrder !== "desc")) return null;
  return { key, order: rawOrder };
}

/** WHY: a node's default view (evidence pictures open as thumbnails, other rows as columns) is never written to the URL; any other choice is. */
export type ExplorerView = "columns" | "thumbnails" | "chat" | "histogram" | "map";
export const EXPLORER_VIEWS: readonly ExplorerView[] = ["columns", "thumbnails", "chat", "histogram", "map"];

export const THUMBNAIL_KINDS: readonly string[] = ["media-image", "synthetic-media"];

export function defaultExplorerView(
  collection: string | null | undefined,
  kind: string | undefined,
): ExplorerView {
  return collection === "artifacts" && kind !== undefined && THUMBNAIL_KINDS.includes(kind)
    ? "thumbnails"
    : "columns";
}

/** Weekday ids of `wd=` (r4 §2.3; Monday first, like the server's `weekday=`). */
export { WEEKDAY_IDS };

function listParam(value: string): string[] {
  return value
    .split(",")
    .map((part) => safeDecode(part).trim())
    .filter(Boolean);
}

export const COLLECTION_IDS: readonly CollectionId[] = [
  "intake",
  "search",
  "files",
  "docs",
  "artifacts",
  "timeline",
  "indicators",
  "review",
  "outputs",
  "analysis",
  "process",
  "derived",
  "user-activity",
  "installed-programs",
  "registry",
];

const REVIEW_STATUSES: readonly ReviewStatus[] = [
  "relevant",
  "needs-review",
  "excluded",
  "include-in-report",
];
const VIEWER_MODES: readonly ViewerMode[] = [
  "source",
  "hex",
  "sqlite",
  "image",
  "document",
  "email",
  "media",
  "archive",
  "meta",
];

/**
 * WHY: `{sub}` is the route's `kind` on these views, a different thing on each: the artifact or
 * analysis kind, the 통합 보기 table (people, devices, paths, attachments, credentials, urls), the
 * 레지스트리 탐색기 hive id, the 사용자 행위 category.
 */
const KIND_SUB_VIEWS: ReadonlySet<CollectionId> = new Set<CollectionId>([
  "artifacts",
  "analysis",
  "derived",
  "registry",
  "user-activity",
]);

export const EMPTY_ROUTE: Route = Object.freeze({ runId: null, collection: null }) as Route;

export function isCollectionId(value: string | null | undefined): value is CollectionId {
  return !!value && (COLLECTION_IDS as readonly string[]).includes(value);
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Parse a location hash (with or without the leading `#`). Unknown shapes → EMPTY_ROUTE. */
export function parseHash(hash: string): Route {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  if (!raw.startsWith("/")) return { ...EMPTY_ROUTE };
  const queryIndex = raw.indexOf("?");
  const pathPart = queryIndex >= 0 ? raw.slice(0, queryIndex) : raw;
  const queryPart = queryIndex >= 0 ? raw.slice(queryIndex + 1) : "";
  const segments = pathPart.split("/").filter(Boolean).map(safeDecode);
  if (segments[0] !== "case" || !segments[1]) return { ...EMPTY_ROUTE };

  const route: Route = { runId: segments[1], collection: "intake" };
  // Stage form `/{stage}/{view}/{sub}`; anything else is a legacy `/{collection}/{sub}` link.
  let view: string | undefined;
  let sub: string | undefined;
  const head = segments[2];
  if (isStage(head)) {
    if (head === "process") {
      route.collection = "process";
      if (segments[3]) route.kind = segments[3];
    } else if (head === "review") {
      route.collection = "review";
      sub = segments[3] === "board" ? segments[4] : segments[3];
    } else if (head === "report") {
      route.collection = "outputs";
    } else if (head === "explore") {
      view = segments[3];
      route.collection =
        view && (EXPLORE_VIEWS as readonly string[]).includes(view) ? (view as CollectionId) : "files";
      sub = segments[4];
    }
  } else {
    route.collection = isCollectionId(head) ? head : "intake";
    sub = segments[3];
  }
  if (sub && route.collection && KIND_SUB_VIEWS.has(route.collection)) route.kind = sub;
  if (sub && route.collection === "review" && (REVIEW_STATUSES as readonly string[]).includes(sub)) {
    route.status = sub as ReviewStatus;
  }

  for (const pair of queryPart.split("&")) {
    if (!pair) continue;
    const eq = pair.indexOf("=");
    const key = eq >= 0 ? pair.slice(0, eq) : pair;
    const value = eq >= 0 ? pair.slice(eq + 1) : "";
    if (key === "q" && value) route.q = safeDecode(value);
    else if (key === "report" && value === "1") route.report = true;
    else if (key === "row" && value) {
      const ref = decodeRowRef(value);
      if (ref) route.row = ref;
    } else if (key === "mode" && (VIEWER_MODES as readonly string[]).includes(value)) {
      route.mode = value as ViewerMode;
    } else if (key === "from" && value) route.from = safeDecode(value);
    else if (key === "to" && value) route.to = safeDecode(value);
    else if (key === "tz" && value) route.tz = safeDecode(value);
    else if (key === "view" && (EXPLORER_VIEWS as readonly string[]).includes(value)) {
      route.view = value as ExplorerView;
    } else if (
      key === "category" &&
      value &&
      ((route.collection === "artifacts" && !route.kind) ||
        route.collection === "files" ||
        route.collection === "docs")
    ) {
      route.category = safeDecode(value);
    } else if (key === "path" && value) route.path = safeDecode(value);
    else if (key === "sort" && value && hasServerSort(route)) {
      const sort = parseSortParam(safeDecode(value));
      if (sort) route.sort = sort;
    } else if (key === "id" && value && route.collection === "analysis") {
      route.analysisId = safeDecode(value);
    } else if (key === "cf" && value) {
      const list = parseColumnFilters(value);
      if (list.length) route.cf = list;
    } else if (key === "cols" && value && hasKindSort(route)) {
      const list = listParam(value).filter((col) => col.startsWith("details.") && isServerSortKey(col));
      if (list.length) route.cols = [...new Set(list)];
    } else if (key === "status" && value) {
      const list = listParam(value).filter((v): v is ReviewStatus =>
        (REVIEW_STATUSES as readonly string[]).includes(v),
      );
      if (list.length) route.statuses = list;
    } else if (key === "types" && value) {
      const list = listParam(value);
      if (list.length) route.types = list;
    } else if (key === "tags" && value) {
      const list = listParam(value);
      if (list.length) route.tags = list;
    } else if (key === "flag" && value) {
      const id = safeDecode(value).trim();
      if (id && !(route.flags ?? []).includes(id)) route.flags = [...(route.flags ?? []), id];
    } else if (key === "flag_grade" && (value === "A" || value === "B" || value === "C")) {
      route.flagGrade = value;
    } else if ((RECORD_FIELD_KEYS as readonly string[]).includes(key) && value) {
      const field = key as RecordFieldKey;
      const item = safeDecode(value).trim();
      const list = route.fields?.[field] ?? [];
      if (item && !list.includes(item)) route.fields = { ...route.fields, [field]: [...list, item] };
    } else if (key === "note" && value === "1") {
      route.notes = true;
    } else if (key === "dir" && route.collection === "files") {
      // `dir=/` = volume root; the leading slash keeps an empty folder path visible in the URL.
      route.dir = safeDecode(value).replace(/^\/+/, "");
    } else if (key === "rec" && value === "1" && route.collection === "files") {
      route.rec = true;
    } else if (
      key === "special" &&
      route.collection === "files" &&
      (FS_SPECIALS as readonly string[]).includes(value)
    ) {
      route.special = value as FsSpecial;
    } else if (key === "key" && value && route.collection === "registry") {
      route.key = safeDecode(value);
    } else if (key === "wd" && value) {
      const list = normalizeWeekdays(listParam(value));
      if (list.length) route.weekdays = list;
    } else if (key === "hours" && normalizeHours(value)) {
      // An empty / malformed window (9-9, 25-03) is dropped, never kept as an inert chip.
      route.hours = normalizeHours(value);
    } else if (key === "offhours" && value === "1") {
      route.offhours = true;
    } else if (key === "partial" && value === "1") {
      route.partial = true;
    } else if (key === "content" && value) {
      const list = normalizeContent(listParam(value));
      if (list.length) route.content = list;
    } else if (key === "geo" && value && route.collection === "artifacts") {
      // 위치 상자: located rows are artifact rows (the server takes geo= on /artifacts only).
      const box = safeDecode(value);
      if (parseGeo(box)) route.geo = box;
    } else if (key === "family" && value && route.collection === "timeline") {
      const list = listParam(value);
      if (list.length) route.family = list;
    } else if (key === "ext" && value) {
      const list = listParam(value);
      if (list.length) route.ext = list;
    }
  }
  return route;
}

/** Serialise a route to a hash string (`#/…`). Inverse of `parseHash` for valid routes. */
export function serializeRoute(route: Route): string {
  if (!route.runId) return "#/";
  const collection = route.collection ?? "intake";
  const base = `#/case/${encodeURIComponent(route.runId)}`;
  let path: string;
  switch (stageOfCollection(collection)) {
    case "intake":
      path = `${base}/intake`;
      break;
    case "process":
      path = `${base}/process${route.kind ? `/${encodeURIComponent(route.kind)}` : ""}`;
      break;
    case "review":
      path = `${base}/review/board${route.status ? `/${route.status}` : ""}`;
      break;
    case "report":
      path = `${base}/report/outputs`;
      break;
    default:
      path = `${base}/explore/${collection}`;
      if (KIND_SUB_VIEWS.has(collection) && route.kind) path += `/${encodeURIComponent(route.kind)}`;
  }
  const query: string[] = [];
  if (
    ((collection === "artifacts" && !route.kind) || collection === "files" || collection === "docs") &&
    route.category
  ) {
    query.push(`category=${encodeURIComponent(route.category)}`);
  }
  if (collection === "analysis" && route.analysisId) query.push(`id=${encodeURIComponent(route.analysisId)}`);
  if (route.report) query.push("report=1");
  if (route.q) query.push(`q=${encodeURIComponent(route.q)}`);
  if (route.row) query.push(`row=${encodeRowRef(route.row)}`);
  if (route.row && route.mode) query.push(`mode=${route.mode}`);
  if (route.from) query.push(`from=${encodeURIComponent(route.from)}`);
  if (route.to) query.push(`to=${encodeURIComponent(route.to)}`);
  if (route.statuses?.length) query.push(`status=${route.statuses.join(",")}`);
  if (route.types?.length) query.push(`types=${route.types.map(encodeURIComponent).join(",")}`);
  if (route.tags?.length) query.push(`tags=${route.tags.map(encodeURIComponent).join(",")}`);
  if (route.ext?.length) query.push(`ext=${route.ext.map(encodeURIComponent).join(",")}`);
  if (route.path) query.push(`path=${encodeURIComponent(route.path)}`);
  if (route.notes) query.push("note=1");
  if (collection === "files" && route.dir !== undefined) {
    query.push(`dir=${encodeURIComponent(`/${route.dir}`)}`);
    if (route.rec) query.push("rec=1");
  }
  if (collection === "files" && route.special) query.push(`special=${route.special}`);
  if (collection === "registry" && route.key) query.push(`key=${encodeURIComponent(route.key)}`);
  if (route.weekdays?.length) query.push(`wd=${route.weekdays.join(",")}`);
  if (route.hours) query.push(`hours=${route.hours}`);
  if (route.offhours) query.push("offhours=1");
  if (route.partial) query.push("partial=1");
  if (route.content?.length) query.push(`content=${route.content.map(encodeURIComponent).join(",")}`);
  if (collection === "artifacts" && route.geo)
    query.push(`geo=${route.geo.split(",").map(encodeURIComponent).join(",")}`);
  if (collection === "timeline" && route.family?.length)
    query.push(`family=${route.family.map(encodeURIComponent).join(",")}`);
  if (route.flagGrade) query.push(`flag_grade=${route.flagGrade}`);
  for (const id of route.flags ?? []) query.push(`flag=${encodeURIComponent(id)}`);
  for (const field of RECORD_FIELD_KEYS) {
    for (const item of route.fields?.[field] ?? []) query.push(`${field}=${encodeURIComponent(item)}`);
  }
  if (route.tz) query.push(`tz=${encodeURIComponent(route.tz)}`);
  if (route.view && route.view !== defaultExplorerView(collection, route.kind))
    query.push(`view=${route.view}`);
  if (route.cf?.length) {
    const cf = serializeColumnFilters(route.cf);
    if (cf) query.push(`cf=${cf}`);
  }
  if (hasServerSort({ collection, kind: route.kind, category: route.category }) && route.sort) {
    query.push(`sort=${encodeURIComponent(route.sort.key)}:${route.sort.order}`);
  }
  if (hasKindSort({ collection, kind: route.kind }) && route.cols?.length) {
    query.push(`cols=${route.cols.map(encodeURIComponent).join(",")}`);
  }
  return query.length ? `${path}?${query.join("&")}` : path;
}

export function routesEqual(a: Route, b: Route): boolean {
  return serializeRoute(a) === serializeRoute(b);
}

/** True when the two routes show a different grid (run, collection or sub-node). */
export function collectionChanged(a: Route, b: Route): boolean {
  return (
    a.runId !== b.runId ||
    a.collection !== b.collection ||
    a.kind !== b.kind ||
    a.status !== b.status ||
    a.category !== b.category ||
    a.analysisId !== b.analysisId ||
    a.dir !== b.dir ||
    Boolean(a.rec) !== Boolean(b.rec) ||
    a.special !== b.special
  );
}

/** True for a case link in the pre-stage form (`#/case/{run}/{collection}…`), which is rewritten. */
export function isLegacyCaseHash(hash: string): boolean {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  const path = raw.split("?")[0] ?? "";
  const segments = path.split("/").filter(Boolean);
  return segments[0] === "case" && Boolean(segments[1]) && !isStage(segments[2]);
}

/**
 * Redirect a legacy case link to its stage form (history replace, no new entry). Returns the
 * route when the address bar was rewritten. Never touches a fragment still carrying `token=`.
 */
export function canonicalizeHash(): Route | null {
  if (typeof window === "undefined") return null;
  const hash = window.location.hash;
  if (!isLegacyCaseHash(hash) || /[#&?]token=/.test(hash)) return null;
  const route = parseHash(hash);
  window.history.replaceState(
    null,
    "",
    window.location.pathname + window.location.search + serializeRoute(route),
  );
  return route;
}

/** Remove `token=` from a fragment, keeping any route that shares it. */
export function stripTokenFromHash(hash: string): string {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  if (!raw.startsWith("/")) return "";
  const queryIndex = raw.indexOf("?");
  if (queryIndex < 0) return `#${raw}`;
  const kept = raw
    .slice(queryIndex + 1)
    .split("&")
    .filter((pair) => pair && !pair.startsWith("token="));
  const path = raw.slice(0, queryIndex);
  return kept.length ? `#${path}?${kept.join("&")}` : `#${path}`;
}

/**
 * Move a `#token=` launch fragment into session storage (client.ts) and strip
 * only the token from the address bar. Returns true when a token was found.
 */
export function captureLaunchToken(): boolean {
  // client.ts matches `[#&]token=`; a routed fragment carries it after `?`.
  const hash = window.location.hash.replace("?token=", "&token=");
  return captureFragmentToken(hash, undefined, () => {
    const next = stripTokenFromHash(window.location.hash);
    window.history.replaceState(null, "", window.location.pathname + window.location.search + next);
  });
}

export function currentHashRoute(): Route {
  return typeof window === "undefined" ? { ...EMPTY_ROUTE } : parseHash(window.location.hash);
}

/** Write a route to the address bar. Does not notify listeners (the store does that). */
export function writeHash(route: Route, replace: boolean): void {
  const next = serializeRoute(route);
  if (window.location.hash === next) return;
  const url = window.location.pathname + window.location.search + next;
  if (replace) window.history.replaceState(null, "", url);
  else window.history.pushState(null, "", url);
}

/** Subscribe to back/forward and manual hash edits. */
export function onHashChange(listener: (route: Route) => void): () => void {
  const handler = () => {
    canonicalizeHash();
    listener(currentHashRoute());
  };
  window.addEventListener("hashchange", handler);
  window.addEventListener("popstate", handler);
  return () => {
    window.removeEventListener("hashchange", handler);
    window.removeEventListener("popstate", handler);
  };
}
