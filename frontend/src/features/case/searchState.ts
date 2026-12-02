import { create } from "zustand";
import type { SavedSearch } from "../../api/caseDb";
import { DEFAULT_SEARCH_OPTIONS, type SearchOptions } from "../../api/keywordPacks";
import type { QuestionPack } from "../../api/questionPacks";
import { searchFromQuestion } from "../../api/questionSearch";

/**
 * Search terms in the top-bar text (the routed `q`): whitespace/comma separated, a `"quoted
 * phrase"` stays one term. The search field shows, the route carries and the request sends
 * the same terms through this pair.
 */
export function parseSearchQuery(q: string | undefined, mode: SearchOptions["mode"] = "exact"): string[] {
  const terms: string[] = [];
  // A regex owns its commas (including quantifiers such as a{2,4}).
  const token = mode === "regex" ? /"([^"]*)"|[^\s]+/g : /"([^"]*)"|[^\s,"]+/g;
  for (const match of (q ?? "").matchAll(token)) {
    const term = (match[1] ?? match[0]).trim();
    if (term) terms.push(term);
  }
  return terms;
}

export function formatSearchQuery(keywords: string[]): string {
  return keywords.map((term) => (/[\s,]/.test(term) ? `"${term}"` : term)).join(" ");
}

/**
 * Search options + the keywords the top-bar search (S1) is about to run.
 * The options popover writes here; the grid's search request (gridBridge `searchSpec`) reads
 * `options`. The draft belongs to one run (`runId`): a question or saved search chosen in case A
 * is never saved or run against case B (D30-6).
 */
interface SearchState {
  /** The run this draft was made for; `null` before anything was chosen. */
  runId: string | null;
  keywords: string[];
  /** Last submitted field text, so a mode change can reinterpret its comma separators. */
  submittedQuery: string | null;
  options: SearchOptions;
  popoverOpen: boolean;
  submitQuery: (query: string, runId: string) => void;
  patchOptions: (patch: Partial<SearchOptions>) => void;
  resetOptions: () => void;
  setPopoverOpen: (open: boolean) => void;
  /** Load a saved search into the state (keywords + sources + limit). */
  applySaved: (search: SavedSearch, runId: string) => void;
  /** 질문 팩 하나를 검색으로 옮긴다(검색어 + 범위·확장자·키워드 팩). */
  applyQuestion: (pack: QuestionPack, runId: string) => void;
  /** Another run opened: drop the previous run's draft (keywords and options). */
  enterRun: (runId: string | null) => void;
}

function updateOptions(s: SearchState, options: SearchOptions) {
  return {
    options,
    keywords:
      s.submittedQuery !== null && s.options.mode !== options.mode
        ? parseSearchQuery(s.submittedQuery, options.mode)
        : s.keywords,
  };
}

export const useSearchState = create<SearchState>((set) => ({
  runId: null,
  keywords: [],
  submittedQuery: null,
  options: DEFAULT_SEARCH_OPTIONS,
  popoverOpen: false,
  submitQuery: (query, runId) =>
    set((s) => ({ submittedQuery: query, keywords: parseSearchQuery(query, s.options.mode), runId })),
  patchOptions: (patch) => set((s) => updateOptions(s, { ...s.options, ...patch })),
  resetOptions: () => set((s) => updateOptions(s, DEFAULT_SEARCH_OPTIONS)),
  setPopoverOpen: (popoverOpen) => set({ popoverOpen }),
  applySaved: (search, runId) =>
    set((s) => ({
      runId,
      submittedQuery: null,
      keywords: Array.isArray(search.keywords) ? search.keywords.map(String) : [],
      options: {
        ...s.options,
        sources: Array.isArray(search.sources) ? search.sources.map(String) : s.options.sources,
        limit: typeof search.limit === "number" ? search.limit : s.options.limit,
      },
    })),
  applyQuestion: (pack, runId) =>
    set((s) => {
      const search = searchFromQuestion(pack);
      return {
        runId,
        submittedQuery: null,
        keywords: search.keywords,
        options: { ...s.options, ...search.options },
      };
    }),
  enterRun: (runId) =>
    set((s) =>
      s.runId === runId
        ? s
        : { runId, submittedQuery: null, keywords: [], options: DEFAULT_SEARCH_OPTIONS, popoverOpen: false },
    ),
}));

/** The draft keywords when they were made for `runId`; another run's draft is not this run's. */
export function draftKeywordsFor(runId: string | null): string[] {
  const state = useSearchState.getState();
  return runId && state.runId === runId ? state.keywords : [];
}
