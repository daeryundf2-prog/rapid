import { api } from "../client";
import { asNumber, asRows, enc, now, type RawPage } from "./page";

/**
 * Which list a `/docs` page holds. The paged collection names itself (`pagination.collection`);
 * servers that page `results` still carry `candidates` as an EMPTY list (`omitted_fields`), so a
 * mere array is not enough to pick it.
 */
export function docsRowsKey(
  payload: Record<string, unknown>,
  pagination: Record<string, unknown>,
): "candidates" | "results" {
  if (pagination.collection === "candidates" || pagination.collection === "results")
    return pagination.collection;
  const omitted = Array.isArray(payload.omitted_fields) ? payload.omitted_fields : [];
  if (omitted.includes("candidates")) return "results";
  if (Array.isArray(payload.candidates) && payload.candidates.length > 0) return "candidates";
  return Array.isArray(payload.results) ? "results" : "candidates";
}

/** Docs route value of the "일치만" toggle (`#/case/{run}/explore/docs?category=matched`). */
export const DOCS_MATCHED = "matched";

/** Docs route value for the non-matching documents (`all=1&matched=0`). */
export const DOCS_UNMATCHED = "unmatched";

/** Which `/docs` list is requested: every document, the keyword matches only, or the non-matches. */
export type DocsView = "all" | "matched" | "unmatched";

/** Query suffix per view: `all=1` pages `candidates`; plain `/docs` pages `results` (matches). */
export function docsViewQuery(view: DocsView): string {
  if (view === "matched") return "";
  return view === "unmatched" ? "&all=1&matched=0" : "&all=1";
}

/**
 * `GET /docs`: every document candidate (`all=1` pages `candidates`), the non-matches
 * (`all=1&matched=0`), or only the keyword matches (plain request, pages `results`). A server that still pages only `results` (the matches) is read as
 * before; `meta.docs_rows` says which list the rows came from ("candidates" | "results").
 */
export async function fetchDocsPage(
  runId: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
  view: DocsView = "all",
  textQuery?: string,
  kinds?: readonly string[],
): Promise<RawPage> {
  const started = now();
  const extraParams = new URLSearchParams();
  const q = textQuery?.trim();
  if (q) extraParams.set("q", q);
  for (const kind of kinds ?? []) {
    const clean = kind.trim();
    if (clean) extraParams.append("kind", clean);
  }
  const extraText = extraParams.toString();
  const extra = extraText ? `&${extraText}` : "";
  const payload = await api<Record<string, unknown>>(
    `/api/runs/${enc(runId)}/docs?offset=${offset}&limit=${limit}${docsViewQuery(view)}${extra}`,
    { signal },
  );
  const pagination =
    payload.pagination && typeof payload.pagination === "object" && !Array.isArray(payload.pagination)
      ? (payload.pagination as Record<string, unknown>)
      : {};
  const key = docsRowsKey(payload, pagination);
  const rows = asRows(payload[key]);
  const serverFiltered = Boolean(extra) || pagination.filtered === true;
  const total = serverFiltered
    ? (asNumber(payload.matched) ?? asNumber(pagination.matched) ?? asNumber(pagination.total))
    : ((view === "matched"
        ? (asNumber(payload.matched_count) ?? asNumber(payload.matched) ?? asNumber(pagination.matched))
        : null) ??
      asNumber(pagination.total) ??
      asNumber(payload.total) ??
      asNumber(payload.record_count));
  const hasMore =
    pagination.has_more === true ||
    payload.has_more === true ||
    (total !== null ? offset + rows.length < total : rows.length >= limit);
  const scanned = asNumber(pagination.scanned);
  return {
    rows,
    offset,
    backend: "file",
    elapsedMs: Math.round(now() - started),
    total: total ?? (hasMore ? null : offset + rows.length),
    truncated: pagination.truncated === true,
    hasMore,
    ...(scanned !== null ? { scanned } : {}),
    meta: { docs_rows: key, ...(serverFiltered ? { matched: total } : {}) },
  };
}
