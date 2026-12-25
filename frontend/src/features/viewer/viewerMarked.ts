/** WHY: verdict state: A mark the viewer wrote itself (its ⋯ menu): the lists of that run show it only after a refresh. */
const VIEWER_MARKED = "rapidtriage:viewer-marked";

export function announceViewerMark(runId: string): void {
  window.dispatchEvent(new CustomEvent(VIEWER_MARKED, { detail: { runId } }));
}

export function onViewerMark(listener: (runId: string) => void): () => void {
  const handle = (event: Event) => {
    const runId = (event as CustomEvent<{ runId?: string }>).detail?.runId;
    if (runId) listener(runId);
  };
  window.addEventListener(VIEWER_MARKED, handle);
  return () => window.removeEventListener(VIEWER_MARKED, handle);
}
