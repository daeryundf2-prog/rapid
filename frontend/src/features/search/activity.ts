import { create } from "zustand";

type SearchBackend = "index" | "scan";
type IndexFailure = "none" | "corrupt" | "stale";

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
  arrived: { backend: SearchBackend; warnings: readonly string[] } | null;
  /** Why the search runs as a scan although the run may have an index (an option only the scan has). */
  scanReason: string | null;
  indexFailure: IndexFailure | null;
  /** The analyst stopped the pending search. */
  cancelled: boolean;
  begin: (runId: string, backend: SearchBackend, scanReason: string | null) => number;
  fallBack: (search: number, failure: IndexFailure) => void;
  arrive: (search: number, backend: SearchBackend, warnings: readonly string[]) => void;
  /** The pending first page ended without rows (error, abort). */
  settle: (search: number) => void;
  cancel: () => void;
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
  arrive: (search, backend, warnings) =>
    set((state) => (state.current === search ? { pending: null, arrived: { backend, warnings } } : state)),
  settle: (search) => set((state) => (state.current === search ? { pending: null } : state)),
  cancel: () => set({ pending: null, cancelled: true }),
}));
