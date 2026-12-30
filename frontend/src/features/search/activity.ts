import { create } from "zustand";
import type { SearchAnswer } from "../../api/collections/page";

type SearchBackend = SearchAnswer["backend"];
type IndexFailure = NonNullable<SearchAnswer["indexFailure"]>;

/**
 * What the search grid's first page is doing, for the status line above the grid. The page
 * fetcher writes it (`rows.ts`); later pages load silently like any other grid page.
 */
interface SearchActivity {
  runId: string | null;
  current: number;
  /** A first page is on its way from this backend. */
  pending: SearchBackend | null;
  /** Backend of the last first page that arrived, with the server's notes on it. */
  arrived: Pick<SearchAnswer, "backend" | "warnings" | "outOfTime"> | null;
  /** Why the search runs as a scan although the run may have an index (an option only the scan has). */
  scanReason: string | null;
  indexFailure: IndexFailure | null;
  /** The analyst stopped the pending search. */
  cancelled: boolean;
  begin: (runId: string, backend: SearchBackend, scanReason: string | null) => number;
  fallBack: (search: number, failure: IndexFailure) => void;
  arrive: (search: number, answer: SearchAnswer) => void;
  /** WHY: provenance: the rows of this answer are on screen, fetched now or kept from before. */
  show: (runId: string, answer: SearchAnswer) => void;
  /** The pending first page ended without rows (error, abort). */
  settle: (search: number) => void;
  cancel: () => void;
}

function answered({ scanReason, indexFailure, ...arrived }: SearchAnswer) {
  return { arrived, scanReason, indexFailure };
}

export const useSearchActivity = create<SearchActivity>((set, get) => ({
  runId: null,
  current: 0,
  pending: null,
  arrived: null,
  scanReason: null,
  indexFailure: null,
  cancelled: false,
  begin: (runId, backend, scanReason) => {
    const search = get().current + 1;
    set((state) => ({
      runId,
      current: search,
      pending: backend,
      arrived: state.runId === runId ? state.arrived : null,
      scanReason,
      indexFailure: null,
      cancelled: false,
    }));
    return search;
  },
  fallBack: (search, failure) =>
    set((state) => (state.current === search ? { pending: "scan", indexFailure: failure } : state)),
  arrive: (search, answer) =>
    set((state) => (state.current === search ? { pending: null, ...answered(answer) } : state)),
  show: (runId, answer) =>
    set((state) => ({
      runId,
      current: state.current + 1,
      pending: null,
      cancelled: false,
      ...answered(answer),
    })),
  settle: (search) => set((state) => (state.current === search ? { pending: null, arrived: null } : state)),
  cancel: () => set({ pending: null, cancelled: true }),
}));
