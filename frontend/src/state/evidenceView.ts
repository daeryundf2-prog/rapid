import { useEffect } from "react";
import { create } from "zustand";
import { api } from "../api/client";
import {
  type EvidencePaths,
  type EvidenceView,
  evidencePath,
  evidenceView,
  locateInEvidence,
  recoveredName,
  storedPathText,
} from "../utils/evidencePath";
import { flatValue } from "../utils/flatValue";
import { useArtifactRunRevision } from "./hooks";
import { artifactRunRevision } from "./slices/runs";
import { useAppStore } from "./store";

export const useEvidenceViews = create<Record<string, EvidenceView>>(() => ({}));

const loads = new Map<string, { revision: string | null; done: Promise<void> }>();

/** Forget the names and deletion marks of a run whose result was replaced: they describe other files. */
export function resetEvidenceView(runId: string): void {
  loads.delete(runId);
  useEvidenceViews.setState(({ [runId]: _replaced, ...views }) => views, true);
}

export function loadEvidenceView(runId: string): Promise<void> {
  const revision = artifactRunRevision(useAppStore.getState(), runId);
  const known = loads.get(runId);
  if (known?.revision === revision) return known.done;
  if (known) resetEvidenceView(runId);
  const load = {
    revision,
    done: api<EvidencePaths & { final: boolean }>(`/api/runs/${encodeURIComponent(runId)}/evidence-paths`)
      .then((paths) => {
        if (loads.get(runId) !== load) return;
        useEvidenceViews.setState({ [runId]: evidenceView(paths) });
        // WHY: a run that is still extracting its evidence does not know yet which files were deleted.
        if (!paths.final) loads.delete(runId);
      })
      .catch(() => {
        if (loads.get(runId) === load) loads.delete(runId);
      }),
  };
  loads.set(runId, load);
  return load.done;
}

export function useEvidenceView(runId: string | null | undefined): EvidenceView | undefined {
  const revision = useArtifactRunRevision(runId ?? null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a replaced result has its own names
  useEffect(() => {
    if (runId) void loadEvidenceView(runId);
  }, [runId, revision]);
  return useEvidenceViews((views) => (runId ? views[runId] : undefined));
}

function viewOf(runId: string | null | undefined): EvidenceView | undefined {
  const id = runId ?? useAppStore.getState().route.runId;
  return id ? useEvidenceViews.getState()[id] : undefined;
}

export function shownPath(stored: string, runId?: string | null): string {
  return evidencePath(stored, viewOf(runId));
}

export function isRecovered(stored: string | null | undefined, runId?: string | null): boolean {
  return Boolean(stored && locateInEvidence(stored, viewOf(runId))?.recovered);
}

export function citedPath(stored: string, runId?: string | null): string {
  return shownPath(stored, runId) + (isRecovered(stored, runId) ? " (삭제된 파일)" : "");
}

export function shownName(name: string, stored: string | null | undefined, runId?: string | null): string {
  if (!stored) return name;
  const base = stored.replace(/\\/g, "/").split("/").pop();
  return name === base || name === stored ? (recoveredName(stored, viewOf(runId)) ?? name) : name;
}

export function shownValue(value: unknown): string {
  const show = (item: unknown) => (typeof item === "string" ? evidencePath(item, viewOf(null), false) : item);
  return flatValue(Array.isArray(value) ? value.map(show) : show(value));
}

export function storedText(shown: string): string {
  return storedPathText(shown, viewOf(null));
}
