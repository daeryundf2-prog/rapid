/**
 * Pure data mapping behind the 접수 dashboard cards (plan §9 X1). Every card
 * reads one of these so the mapping is unit-tested without rendering.
 */

import type { SavedSearch } from "../../api/caseDb";
import type { CanonicalCounts } from "../../api/runs";
import { formatSearchQuery } from "../case/searchState";

// --- keywords ---------------------------------------------------------------

export interface KeywordRow {
  id: string;
  label: string;
  /** Search query (`q=`) the row opens. */
  query: string;
  keywords: string[];
  source: "profile" | "saved";
  savedSearch?: SavedSearch;
}

/** Run-profile keywords first, then saved searches (deduplicated by query). */
export function keywordRows(profileKeywords: readonly string[], saved: readonly SavedSearch[]): KeywordRow[] {
  const rows: KeywordRow[] = [];
  const seen = new Set<string>();
  for (const keyword of profileKeywords) {
    const label = keyword.trim();
    const query = formatSearchQuery([label]);
    if (!label || seen.has(query)) continue;
    seen.add(query);
    rows.push({ id: `profile:${label}`, label, query, keywords: [label], source: "profile" });
  }
  saved.forEach((search, index) => {
    // The same text the search field shows and the request parses: phrases stay one term (D30-5).
    const keywords = (search.keywords ?? []).map((keyword) => String(keyword).trim()).filter(Boolean);
    const query = formatSearchQuery(keywords);
    if (!query) return;
    rows.push({
      id: `saved:${index}:${search.name}`,
      label: search.name || query,
      query,
      keywords,
      source: "saved",
      savedSearch: search,
    });
  });
  return rows;
}

// --- evidence ---------------------------------------------------------------

export function evidenceItemCount(counts: CanonicalCounts | undefined): number | undefined {
  return counts ? (counts.files ?? 0) + (counts.artifacts ?? 0) : undefined;
}
