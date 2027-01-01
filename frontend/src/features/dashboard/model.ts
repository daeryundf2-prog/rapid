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
  /** WHY: evidence: the text whose hits are counted; the count takes it as it is, without the quotes of a phrase. */
  counted: string;
  /** WHY: evidence: documents in which the run itself found a phrase, also across the end of a line. */
  atLeast?: number;
  source: "profile" | "saved";
  savedSearch?: SavedSearch;
}

/** Run-profile keywords first, then saved searches (deduplicated by query). */
export function keywordRows(
  profileKeywords: readonly string[],
  saved: readonly SavedSearch[],
  phrases: Readonly<Record<string, number>> = {},
): KeywordRow[] {
  const rows: KeywordRow[] = [];
  const seen = new Set<string>();
  for (const keyword of profileKeywords) {
    const word = keyword.trim();
    if (!word || seen.has(word)) continue;
    seen.add(word);
    rows.push({
      id: `profile:${word}`,
      label: word,
      query: formatSearchQuery([word]),
      counted: word,
      atLeast: phrases[word],
      source: "profile",
    });
  }
  saved.forEach((search, index) => {
    // The same text the search field shows and the request parses: phrases stay one term (D30-5).
    const query = formatSearchQuery((search.keywords ?? []).map(String)).trim();
    if (!query) return;
    rows.push({
      id: `saved:${index}:${search.name}`,
      label: search.name || query,
      query,
      counted: query,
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
