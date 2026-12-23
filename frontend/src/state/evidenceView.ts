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
import { useAppStore } from "./store";

/** The path rule of each opened run (`GET /evidence-paths`), read once; see utils/evidencePath.ts. */
export const useEvidenceViews = create<Record<string, EvidenceView>>(() => ({}));

const loads = new Map<string, Promise<void>>();

async function load(runId: string): Promise<void> {
  try {
    const paths = await api<EvidencePaths & { final: boolean }>(
      `/api/runs/${encodeURIComponent(runId)}/evidence-paths`,
    );
    useEvidenceViews.setState({ [runId]: evidenceView(paths) });
    // WHY: a run that is still extracting does not know yet which files were deleted.
    if (!paths.final) loads.delete(runId);
  } catch {
    // Without the rule a path is shown as it is stored.
    loads.delete(runId);
  }
}

/** Resolves when paths of the run can be shown; never rejects. */
export function loadEvidenceView(runId: string): Promise<void> {
  const pending = loads.get(runId) ?? load(runId);
  loads.set(runId, pending);
  return pending;
}

/** Re-renders with the run's path rule. */
export function useEvidenceView(runId: string | null | undefined): EvidenceView | undefined {
  useEffect(() => {
    if (runId) void loadEvidenceView(runId);
  }, [runId]);
  return useEvidenceViews((views) => (runId ? views[runId] : undefined));
}

function viewOf(runId: string | null | undefined): EvidenceView | undefined {
  const id = runId ?? useAppStore.getState().route.runId;
  return id ? useEvidenceViews.getState()[id] : undefined;
}

/** A stored path as it is shown, copied and cited; `runId` defaults to the open run. */
export function shownPath(stored: string, runId?: string | null): string {
  return evidencePath(stored, viewOf(runId));
}

/** The stored path is the extracted copy of a deleted file. */
export function isRecovered(stored: string | null | undefined, runId?: string | null): boolean {
  return Boolean(stored && locateInEvidence(stored, viewOf(runId))?.recovered);
}

/** `shownPath` for text that leaves the console: it also says that the file was deleted. */
export function citedPath(stored: string, runId?: string | null): string {
  return shownPath(stored, runId) + (isRecovered(stored, runId) ? " (삭제된 파일)" : "");
}

/** `name` (a title taken from `stored`) with the original name when the file was recovered. */
export function shownName(name: string, stored: string | null | undefined, runId?: string | null): string {
  if (!stored) return name;
  const base = stored.replace(/\\/g, "/").split("/").pop();
  return name === base || name === stored ? (recoveredName(stored, viewOf(runId)) ?? name) : name;
}

/** A record value as text; a place in the evidence of the run reads as `shownPath`. */
export function shownValue(value: unknown): string {
  const show = (item: unknown) => (typeof item === "string" ? evidencePath(item, viewOf(null), false) : item);
  return flatValue(Array.isArray(value) ? value.map(show) : show(value));
}

/** Filter text as it is shown → the text a stored path contains. */
export function storedText(shown: string): string {
  return storedPathText(shown, viewOf(null));
}
