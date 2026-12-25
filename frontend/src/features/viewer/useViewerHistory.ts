import { useCallback, useEffect, useReducer, useRef } from "react";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { useAppStore } from "../../state/store";
import { setViewerTarget } from "./adapter";
import { targetKey } from "./history";
import { viewerSession } from "./session";

export function useViewerHistory(target: ViewerTarget | null, row: GridRow | null) {
  // Alt+←/→ history survives a remount of the viewer (review B2-3): it lives in the session.
  const history = useRef(viewerSession().history);
  const historyRows = useRef(viewerSession().rows);
  const [, bumpHistory] = useReducer((value: number) => value + 1, 0);
  const routedRun = useAppStore((s) => s.route.runId);
  const runId = routedRun ?? target?.runId ?? null;
  // WHY: evidence view: Declared before the visit below: a new case drops the old case's targets, then records its own.
  useEffect(() => {
    if (!runId) return;
    const session = viewerSession();
    if (session.runId !== null && session.runId !== runId) {
      history.current.clear();
      historyRows.current.clear();
      bumpHistory();
    }
    session.runId = runId;
  }, [runId]);
  useEffect(() => {
    if (!target || target.runId !== runId) return;
    history.current.visit(target);
    historyRows.current.set(targetKey(target), row);
    bumpHistory();
  }, [target, row, runId]);
  const goHistory = useCallback((direction: "back" | "forward") => {
    const next = direction === "back" ? history.current.back() : history.current.forward();
    if (next) setViewerTarget(next, historyRows.current.get(targetKey(next)) ?? null);
    bumpHistory();
  }, []);
  return {
    back: () => goHistory("back"),
    forward: () => goHistory("forward"),
    canBack: () => history.current.canBack(),
    canForward: () => history.current.canForward(),
  };
}
