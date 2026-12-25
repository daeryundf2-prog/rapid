/** WHY: a locator is a position in a result file, so it names an evidence record only together with `outputs_id`. */
const shown = new Map<string, string>();
const toldOf = new Map<string, string>();
const forgotten = new Map<string, number>();

type OutputsNews = "first" | "changed";
type OutputsListener = (runId: string, news: OutputsNews, askedAt: number) => void;
const listeners = new Set<OutputsListener>();

export function onOutputsNews(listener: OutputsListener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function outputsReader(runId: string): (answer: { outputs_id?: string }) => void {
  const askedAt = Date.now();
  const before = forgotten.get(runId);
  return ({ outputs_id: id }) => {
    if (!id || forgotten.get(runId) !== before) return;
    const known = shown.get(runId);
    if (known === id || toldOf.get(runId) === id) return;
    // WHY: the rows on screen still show the evidence of the first id, so a later one never replaces it.
    if (known === undefined) shown.set(runId, id);
    else toldOf.set(runId, id);
    for (const listener of listeners) listener(runId, known === undefined ? "first" : "changed", askedAt);
  };
}

export function outputsIdField(runId: string): { outputs_id?: string } {
  const id = shown.get(runId);
  return id ? { outputs_id: id } : {};
}

/** WHY: the viewer window judges evidence rows the main window read, so it sends the id of the main window. */
export function followOutputsId(runId: string, { outputs_id: id }: { outputs_id?: string }): void {
  if (id) shown.set(runId, id);
  else shown.delete(runId);
}

export function forgetOutputsId(runId: string): void {
  shown.delete(runId);
  toldOf.delete(runId);
  forgotten.set(runId, (forgotten.get(runId) ?? 0) + 1);
}
