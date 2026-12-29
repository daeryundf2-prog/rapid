/**
 * Public store hooks for every stream (S2 viewer, S3 grid, S4 tree/case).
 * These signatures are the S1 contract; prefer them over `useAppStore`.
 */

import { useShallow } from "zustand/react/shallow";
import { normalizeRunStatus } from "../api/runs";
import type { CollectionId } from "../contracts/collection";
import type { ExplorerView, Route } from "../router";
import { isValidTimezone } from "../utils/time";
import type { PanelLayout } from "./slices/prefs";
import type { NavigateOptions, OpenCollectionOptions } from "./slices/route";
import { artifactRunRevision, currentRun } from "./slices/runs";
import { type AppState, useAppStore } from "./store";

export interface RouteApi {
  route: Route;
  navigate: (route: Route, options?: NavigateOptions) => void;
  patchRoute: (patch: Partial<Route>, options?: NavigateOptions) => void;
  openCollection: (collection: CollectionId, options?: OpenCollectionOptions) => void;
  /** Explorer view from `view=` (S9); "columns" when absent. */
  view: ExplorerView;
}

/** Current route (from the hash) and navigation actions. */
export function useRoute(): RouteApi {
  return useAppStore(
    useShallow((s: AppState) => ({
      route: s.route,
      view: s.route.view ?? "columns",
      navigate: s.navigate,
      patchRoute: s.patchRoute,
      openCollection: s.openCollection,
    })),
  );
}

export function usePanelLayout(): [PanelLayout | null, (layout: PanelLayout | null) => void] {
  return useAppStore(useShallow((s: AppState) => [s.panelLayout, s.setPanelLayout] as const)) as [
    PanelLayout | null,
    (layout: PanelLayout | null) => void,
  ];
}

/** Runs from GET /api/runs (kept fresh by the status bar poller) and the routed run. */
export function useRuns() {
  return useAppStore(
    useShallow((s: AppState) => ({
      runs: s.runs,
      runsStatus: s.runsStatus,
      currentRun: currentRun(s),
    })),
  );
}

export function useRunWithoutResults(runId: string | null): boolean {
  return useAppStore((s) => {
    const run = runId ? s.runs.find((item) => item.run_id === runId) : undefined;
    return ["failed", "interrupted"].includes(normalizeRunStatus(run?.status)) && !run?.outputs;
  });
}

export function useArtifactRunRevision(runId: string | null) {
  return useAppStore((s) => artifactRunRevision(s, runId));
}

export interface TimezoneApi {
  /** Effective display timezone: URL `tz=` > user preference > evidence timezone > "local". */
  timezone: string;
  /** Explicit user/URL choice; null = following the default. */
  choice: string | null;
  setTimezone: (timezone: string | null) => void;
}

/** WHY: `GET /api/runs` names the evidence system's IANA zone (`evidence_timezone`) from the run summary's timezone disclosure. */
export function runEvidenceTimezone(run: unknown): string | null {
  if (!run || typeof run !== "object" || !("evidence_timezone" in run)) return null;
  const zone = run.evidence_timezone;
  return typeof zone === "string" && zone && isValidTimezone(zone) ? zone : null;
}

/** WHY: null while the run that names the evidence zone is not loaded: a date read in another zone would select other rows. */
export function displayTimezone(state: AppState): string | null {
  const run = currentRun(state);
  return state.route.tz ?? state.timezone ?? runEvidenceTimezone(run) ?? (run ? "local" : null);
}

/** Global display timezone for every time column / viewer field (X4). */
export function useTimezone(): TimezoneApi {
  const choice = useAppStore((s) => s.route.tz ?? s.timezone);
  const evidence = useAppStore((s) => runEvidenceTimezone(currentRun(s)));
  const setTimezone = (tz: string | null) => {
    const s = useAppStore.getState();
    s.setTimezone(tz);
    if (s.route.runId) s.patchRoute({ tz: tz ?? undefined }, { replace: true });
  };
  return { timezone: choice ?? evidence ?? "local", choice, setTimezone };
}
