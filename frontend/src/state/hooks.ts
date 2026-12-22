/**
 * Public store hooks for every stream (S2 viewer, S3 grid, S4 tree/case).
 * These signatures are the S1 contract; prefer them over `useAppStore`.
 */

import { useCallback } from "react";
import { useShallow } from "zustand/react/shallow";
import { normalizeRunStatus } from "../api/runs";
import type { CollectionId } from "../contracts/collection";
import type { ExplorerView, Route } from "../router";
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
    return normalizeRunStatus(run?.status) === "failed" && !run?.outputs;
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

/** Evidence timezone carried by the run record (`evidence_timezone` / `timezone`), if any. */
export function runEvidenceTimezone(run: unknown): string | null {
  if (!run || typeof run !== "object") return null;
  const record = run as Record<string, unknown>;
  const request = (record.request ?? {}) as Record<string, unknown>;
  for (const value of [
    record.evidence_timezone,
    record.timezone,
    request.evidence_timezone,
    request.timezone,
  ]) {
    if (typeof value === "string" && value) return value;
  }
  return null;
}

/** Global display timezone for every time column / viewer field (X4). */
export function useTimezone(): TimezoneApi {
  const choice = useAppStore((s) => s.route.tz ?? s.timezone);
  const evidence = useAppStore((s) => runEvidenceTimezone(currentRun(s)));
  const setTimezone = useCallback((tz: string | null) => {
    const s = useAppStore.getState();
    s.setTimezone(tz);
    if (s.route.runId) s.patchRoute({ tz: tz ?? undefined }, { replace: true });
  }, []);
  return { timezone: choice ?? evidence ?? "local", choice, setTimezone };
}
