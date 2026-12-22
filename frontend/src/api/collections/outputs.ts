import type { ServerSort } from "../../contracts/collection";
import { api } from "../client";
import { type ArtifactKindPage, sortStateOf } from "./artifactRequests";
import { type FlagFilter, flagQueryString, hasConditions } from "./listingFilters";
import { asNumber, asRows, enc, now, type RawPage, type TimelineHistogramRow } from "./page";

async function jsonPaged(
  runId: string,
  endpoint: "files" | "docs" | "timeline" | "indicators",
  key: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
  category?: string,
  scope?: string,
  extra = "",
  /** The server filtered the rows (folder, flags, row conditions): `matched` is the total, like a category page. */
  serverFiltered = false,
  /** Server sort of the whole (filtered) collection (timeline `sort=timestamp`). */
  sort?: ServerSort,
): Promise<RawPage> {
  const started = now();
  const filter = `${scope ? `&scope=${enc(scope)}` : ""}${category ? `&category=${enc(category)}` : ""}${extra}`;
  // WHY: the grid reads only rows and paging; a default page also carries megabytes of evidence manifests it never shows.
  const view = endpoint === "docs" ? "" : "&view=list";
  const sortQuery = sort ? `&sort=${enc(sort.key)}&order=${sort.order}` : "";
  const payload = await api<Record<string, unknown>>(
    `/api/runs/${enc(runId)}/${endpoint}?offset=${offset}&limit=${limit}${filter}${sortQuery}${view}`,
    { signal },
  );
  // `scope=inventory` pages may name their list `inventory` or keep `candidates`.
  const rows = asRows(
    key === "inventory" && !Array.isArray(payload.inventory) ? payload.candidates : payload[key],
  );
  const meta: Record<string, unknown> = {};
  // Files rows are joined with the newest NTFS-meta analysis; `null` = never ran (absent = old server).
  if ("ntfs_join" in payload) meta.ntfs_join = payload.ntfs_join;
  // WHY: files pages count candidates and scanned non-candidates (`scope=inventory`) separately (docs/rapidtriage-output-schemas.md).
  for (const key of ["scope", "inventory_count", "candidate_count"] as const) {
    if (key in payload) meta[key] = payload[key];
  }
  const base = {
    ...(Array.isArray(payload.histogram_rows)
      ? { histogramRows: payload.histogram_rows as TimelineHistogramRow[] }
      : {}),
    rows,
    offset,
    backend: "file",
    elapsedMs: Math.round(now() - started),
    ...(Object.keys(meta).length ? { meta } : {}),
    ...(sort ? { sort: sortStateOf(payload as ArtifactKindPage, sort) } : {}),
  };
  const pagination =
    payload.pagination && typeof payload.pagination === "object" && !Array.isArray(payload.pagination)
      ? (payload.pagination as Record<string, unknown>)
      : {};
  if ((category || serverFiltered) && ("matched" in payload || "truncated" in pagination)) {
    // A category-filtered files page (artifact_filter.filter_files_by_category) counts its
    // matches: `matched` is exact, or null when the scan hit its cap (`pagination.truncated`).
    // Its top-level `total` is the copied UNFILTERED payload total — never show that.
    const truncated = pagination.truncated === true;
    const matched = truncated ? null : (asNumber(payload.matched) ?? asNumber(pagination.matched));
    const scanned = asNumber(pagination.scanned);
    return {
      ...base,
      total: matched,
      truncated,
      hasMore: pagination.has_more === true || payload.has_more === true,
      ...(scanned !== null ? { scanned } : {}),
    };
  }
  // paginate_payload (api/app/pagination.py) puts the collection size in `pagination.total`;
  // the outputs themselves (files, indicators) carry no top-level `total`. Falling back to the
  // page length capped the grid at one page ("총 250건") while the tree counted thousands.
  const total = asNumber(pagination.total) ?? asNumber(payload.total) ?? asNumber(payload.record_count);
  const hasMore =
    pagination.has_more === true ||
    payload.has_more === true ||
    (total !== null && offset + rows.length < total);
  if (total === null) {
    // No count at all (very old server): page on while full pages keep coming.
    const more = hasMore || rows.length >= limit;
    return { ...base, total: more ? null : offset + rows.length, truncated: false, hasMore: more };
  }
  return { ...base, total, truncated: false, hasMore };
}

/** 파일 시스템 탐색기 filter of `GET /files`: one fs-tree folder (`path_prefix=`) or special node. */
export interface FilesPathFilter {
  /** Folder relative to the volume root (`""` = root); undefined = no folder filter. */
  dir?: string;
  /** The folder's whole subtree (`recursive=1`) instead of its direct files. */
  recursive?: boolean;
  /** fs-tree special node (`special=orphan|unallocated|slack`). */
  special?: string;
}

/** `&path_prefix=…&recursive=1&special=…` for `GET /files` ("" when no folder filter). */
export function filesPathQueryString(filter: FilesPathFilter | undefined): string {
  const params = new URLSearchParams();
  if (filter?.dir !== undefined) {
    params.set("path_prefix", filter.dir);
    if (filter.recursive) params.set("recursive", "1");
  }
  if (filter?.special) params.set("special", filter.special);
  const text = params.toString();
  return text ? `&${text}` : "";
}

/** `GET /files` (optionally `category=<id>`: documents, images, archives, databases, emails, …). */
export const fetchFilesPage = (
  runId: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
  category?: string,
  flags?: FlagFilter,
  path?: FilesPathFilter,
  textQuery?: string,
  extensions?: readonly string[],
) => {
  const route = parseFilesCategory(category);
  const pathQuery = filesPathQueryString(path);
  const extraParams = new URLSearchParams();
  const q = textQuery?.trim();
  if (q) extraParams.set("q", q);
  for (const ext of extensions ?? []) {
    const clean = ext.trim().replace(/^\.+/, "").toLowerCase();
    if (clean) extraParams.append("extension", clean);
  }
  const extraText = extraParams.toString();
  const suffix = extraText ? `&${extraText}` : "";
  return jsonPaged(
    runId,
    "files",
    route.rowsKey,
    offset,
    limit,
    signal,
    route.category,
    route.scope,
    flagQueryString(flags) + pathQuery + suffix,
    // Folder, 특이사항 and row-condition pages count matches (`matched`, null past the scan cap).
    Boolean(pathQuery) ||
      Boolean(flags?.ids?.length || flags?.grade) ||
      hasConditions(flags) ||
      Boolean(suffix),
  );
};

/**
 * WHY: the files inventory route value follows the API's `scope=inventory` list
 * (docs/rapidtriage-output-schemas.md): `inventory` = scanned non-candidates, `inventory:<id>` =
 * one category of those rows. Any other value is a candidates category.
 */
export const FILES_INVENTORY = "inventory";

export function filesInventoryCategory(category?: string): string {
  return category ? `${FILES_INVENTORY}:${category}` : FILES_INVENTORY;
}

export interface FilesRouteCategory {
  /** `scope=` sent to `/files`; undefined = the default candidates scope. */
  scope?: "inventory";
  /** `category=` sent to `/files`. */
  category?: string;
  /** Response list holding the rows. */
  rowsKey: "candidates" | "inventory";
}

export function parseFilesCategory(value: string | undefined): FilesRouteCategory {
  if (!value) return { rowsKey: "candidates" };
  if (value === FILES_INVENTORY) return { scope: "inventory", rowsKey: "inventory" };
  if (value.startsWith(`${FILES_INVENTORY}:`)) {
    const category = value.slice(FILES_INVENTORY.length + 1);
    return { scope: "inventory", rowsKey: "inventory", ...(category ? { category } : {}) };
  }
  return { category: value, rowsKey: "candidates" };
}

export const fetchTimelinePage = (
  runId: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
  conditions?: Record<string, string | string[]>,
  sort?: ServerSort,
  histogramRows = false,
  textQuery?: string,
  eventTypes?: readonly string[],
) => {
  const extraParams = new URLSearchParams();
  const q = textQuery?.trim();
  if (q) extraParams.set("q", q);
  for (const type of eventTypes ?? []) {
    const clean = type.trim();
    if (clean) extraParams.append("event_type", clean);
  }
  const extraText = extraParams.toString();
  const extra = extraText ? `&${extraText}` : "";
  return jsonPaged(
    runId,
    "timeline",
    "events",
    offset,
    limit,
    signal,
    undefined,
    undefined,
    flagQueryString({ conditions }) + extra + (histogramRows ? "&histogram_rows=1" : ""),
    Object.keys(conditions ?? {}).length > 0 || Boolean(extra),
    sort,
  );
};

export const fetchIndicatorsPage = (
  runId: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
  textQuery?: string,
  types?: readonly string[],
) => {
  const extraParams = new URLSearchParams();
  const q = textQuery?.trim();
  if (q) extraParams.set("q", q);
  for (const type of types ?? []) {
    const clean = type.trim();
    if (clean) extraParams.append("type", clean);
  }
  const extraText = extraParams.toString();
  const extra = extraText ? `&${extraText}` : "";
  return jsonPaged(
    runId,
    "indicators",
    "indicators",
    offset,
    limit,
    signal,
    undefined,
    undefined,
    extra,
    Boolean(extra),
  );
};

export async function fetchOutputRows(runId: string, signal?: AbortSignal): Promise<RawPage> {
  const started = now();
  const payload = await api<{ files?: unknown }>(`/api/runs/${enc(runId)}/output-files`, { signal });
  const rows = asRows(payload.files);
  return {
    rows,
    total: rows.length,
    offset: 0,
    backend: "file",
    truncated: false,
    elapsedMs: Math.round(now() - started),
  };
}
