import { create } from "zustand";
import type { SavedSearch } from "../../api/caseDb";
import { DEFAULT_SEARCH_OPTIONS, type SearchOptions } from "../../api/keywordPacks";
import { type QuestionPack, searchFromQuestion } from "../../api/questionPacks";

/**
 * Search terms in the top-bar text (the routed `q`): whitespace/comma separated, a `"quoted
 * phrase"` stays one term. The search field shows, the route carries and the request sends
 * the same terms through this pair.
 */
export function parseSearchQuery(q: string | undefined): string[] {
  const terms: string[] = [];
  for (const match of (q ?? "").matchAll(/"([^"]*)"|[^\s,"]+/g)) {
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
  options: SearchOptions;
  popoverOpen: boolean;
  setKeywords: (keywords: string[], runId: string) => void;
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

export const useSearchState = create<SearchState>((set) => ({
  runId: null,
  keywords: [],
  options: DEFAULT_SEARCH_OPTIONS,
  popoverOpen: false,
  setKeywords: (keywords, runId) => set({ keywords, runId }),
  patchOptions: (patch) => set((s) => ({ options: { ...s.options, ...patch } })),
  resetOptions: () => set({ options: DEFAULT_SEARCH_OPTIONS }),
  setPopoverOpen: (popoverOpen) => set({ popoverOpen }),
  applySaved: (search, runId) =>
    set((s) => ({
      runId,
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
      return { runId, keywords: search.keywords, options: { ...s.options, ...search.options } };
    }),
  enterRun: (runId) =>
    set((s) =>
      s.runId === runId ? s : { runId, keywords: [], options: DEFAULT_SEARCH_OPTIONS, popoverOpen: false },
    ),
}));

/** The draft keywords when they were made for `runId`; another run's draft is not this run's. */
export function draftKeywordsFor(runId: string | null): string[] {
  const state = useSearchState.getState();
  return runId && state.runId === runId ? state.keywords : [];
}
