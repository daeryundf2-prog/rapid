import { useEffect, useReducer } from "react";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { useArtifactRunRevision } from "../../state/hooks";
import { artifactRunRevision } from "../../state/slices/runs";
import { useAppStore } from "../../state/store";
import { setViewerTarget } from "./adapter";
import { targetKey } from "./history";
import { viewerSession } from "./session";

const revisionOf = (target: ViewerTarget) => artifactRunRevision(useAppStore.getState(), target.runId);

export function useViewerHistory(target: ViewerTarget | null, row: GridRow | null) {
  // Alt+←/→ history survives a remount of the viewer (review B2-3): it lives in the session.
  const [, bumpHistory] = useReducer((value: number) => value + 1, 0);
  const revision = useArtifactRunRevision(target?.runId ?? null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: `revision` says when entries went stale
  useEffect(() => {
    const { history, rows } = viewerSession();
    history.drop((entry) => {
      const seen = rows.get(targetKey(entry));
      if (!seen) return true;
      // WHY: a record opened before the list of cases came has no known evidence revision yet; that is no replaced result.
      const now = revisionOf(entry);
      seen.revision ??= now;
      return now !== null && seen.revision !== now;
    });
    bumpHistory();
  }, [revision]);
  useEffect(() => {
    if (!target) return;
    viewerSession().history.visit(target);
    viewerSession().rows.set(targetKey(target), { row, revision: revisionOf(target) });
    bumpHistory();
  }, [target, row]);
  const goHistory = (direction: "back" | "forward") => {
    const { history, rows } = viewerSession();
    const next = direction === "back" ? history.back() : history.forward();
    if (next) setViewerTarget(next, rows.get(targetKey(next))?.row ?? null);
    bumpHistory();
  };
  return {
    back: () => goHistory("back"),
    forward: () => goHistory("forward"),
    canBack: () => viewerSession().history.canBack(),
    canForward: () => viewerSession().history.canForward(),
  };
}
