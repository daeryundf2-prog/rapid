import { useCallback, useEffect, useReducer, useRef } from "react";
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
  const history = useRef(viewerSession().history);
  const historyRows = useRef(viewerSession().rows);
  const [, bumpHistory] = useReducer((value: number) => value + 1, 0);
  const revision = useArtifactRunRevision(target?.runId ?? null);
  // WHY: after a re-import another record can sit at the locator an entry names.
  // biome-ignore lint/correctness/useExhaustiveDependencies: `revision` says when entries went stale
  useEffect(() => {
    history.current.drop((entry) => {
      const seen = historyRows.current.get(targetKey(entry));
      return !seen || seen.revision !== revisionOf(entry);
    });
    bumpHistory();
  }, [revision]);
  useEffect(() => {
    if (!target) return;
    history.current.visit(target);
    historyRows.current.set(targetKey(target), { row, revision: revisionOf(target) });
    bumpHistory();
  }, [target, row]);
  const goHistory = useCallback((direction: "back" | "forward") => {
    const next = direction === "back" ? history.current.back() : history.current.forward();
    if (next) setViewerTarget(next, historyRows.current.get(targetKey(next))?.row ?? null);
    bumpHistory();
  }, []);
  return {
    back: () => goHistory("back"),
    forward: () => goHistory("forward"),
    canBack: () => history.current.canBack(),
    canForward: () => history.current.canForward(),
  };
}
