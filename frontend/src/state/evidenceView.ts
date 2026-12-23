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

export const useEvidenceViews = create<Record<string, EvidenceView>>(() => ({}));

const loads = new Map<string, Promise<void>>();

async function load(runId: string): Promise<void> {
  try {
    const paths = await api<EvidencePaths & { final: boolean }>(
      `/api/runs/${encodeURIComponent(runId)}/evidence-paths`,
    );
    useEvidenceViews.setState({ [runId]: evidenceView(paths) });
    // WHY: a run that is still extracting its evidence does not know yet which files were deleted.
    if (!paths.final) loads.delete(runId);
  } catch {
    loads.delete(runId);
  }
}

export function loadEvidenceView(runId: string): Promise<void> {
  const pending = loads.get(runId) ?? load(runId);
  loads.set(runId, pending);
  return pending;
}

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
