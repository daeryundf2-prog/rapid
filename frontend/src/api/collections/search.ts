import type { CollectionQuery } from "../../contracts/collection";
import { api } from "../client";
import { asNumber, asRows, enc, type RawPage } from "./page";

/** Unified search (FTS when the run has a case DB, else a bounded scan). Not paged by the API. */
export async function fetchSearchRows(
  runId: string,
  query: Pick<CollectionQuery, "search" | "extension">,
  limit: number,
  signal?: AbortSignal,
): Promise<RawPage> {
  const spec = query.search;
  if (!spec || spec.keywords.length === 0) {
    return { rows: [], total: 0, offset: 0, backend: "none", truncated: false, elapsedMs: 0 };
  }
  // Both the grid's extension filter and the search options' extensions narrow: send what both allow.
  const bare = (value: string) => value.trim().replace(/^\./, "").toLowerCase();
  const gridExtensions = query.extension ?? [];
  const optionExtensions = spec.extensions ?? [];
  const allowed = new Set(optionExtensions.map(bare));
  const extensions =
    gridExtensions.length && optionExtensions.length
      ? gridExtensions.filter((value) => allowed.has(bare(value)))
      : [...gridExtensions, ...optionExtensions];
  if (gridExtensions.length && optionExtensions.length && extensions.length === 0) {
    return { rows: [], total: 0, offset: 0, backend: "none", truncated: false, elapsedMs: 0 };
  }
  const params = new URLSearchParams();
  for (const keyword of spec.keywords) params.append("keyword", keyword);
  params.set("limit", String(Math.min(limit, 1000)));
  params.set("search_mode", spec.mode);
  if (spec.mode === "fuzzy" && spec.fuzzyDistance !== undefined) {
    params.set("fuzzy_distance", String(spec.fuzzyDistance));
  }
  for (const source of spec.sources ?? []) params.append("source", source);
  for (const extension of new Set(extensions)) params.append("extension", extension);
  if (spec.pathContains) params.set("path_contains", spec.pathContains);
  if (spec.proximityWindow) params.set("proximity_window", String(spec.proximityWindow));
  if (spec.ocr === false) params.set("ocr", "false");
  for (const pack of spec.keywordPacks ?? []) params.append("keyword_pack", pack);
  if (spec.hideKnownGood) params.set("hide_known_good", "true");
  const payload = await api<Record<string, unknown>>(`/api/runs/${enc(runId)}/search?${params}`, { signal });
  const rows = asRows(payload.matches);
  return {
    rows,
    total: rows.length,
    offset: 0,
    backend: typeof payload.backend === "string" ? payload.backend : "scan",
    truncated: payload.truncated === true,
    elapsedMs: asNumber(payload.elapsed_ms) ?? 0,
  };
}
