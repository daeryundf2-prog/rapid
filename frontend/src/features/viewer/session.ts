import type { GridRow } from "../../contracts/collection";
import type { ViewerMode } from "../../contracts/viewer";
import { TargetHistory } from "./history";
import type { WholeFileFind } from "./wholeFileFind";

/**
 * Viewer state that outlives the viewer component (review B2-3): switching between the
 * three-pane stages (탐색·검토) and the two-column ones (접수·처리·보고) unmounts the viewer,
 * and Alt+←/→ history and the chosen tab must survive that. One viewer exists at a time, so
 * this is a module singleton; tests call resetViewerSession().
 */
export interface ViewerSession {
  history: TargetHistory;
  /** Grid rows of history entries (record fields for the 메타 tab when navigating back). */
  rows: Map<string, { row: GridRow | null; revision: string | null }>;
  /** The tab the user picked, for the target it was picked on. */
  userMode: { key: string; mode: ViewerMode } | null;
  /** The URL `mode=` was already applied once (first target only). */
  restoredMode: boolean;
  find: WholeFileFind | null;
}

function fresh(): ViewerSession {
  return { history: new TargetHistory(), rows: new Map(), userMode: null, restoredMode: false, find: null };
}

let session = fresh();

export function viewerSession(): ViewerSession {
  return session;
}

/** Forget the records and find results of a run whose result was replaced; the history drops their entries. */
export function forgetViewedRecords(runId: string): void {
  for (const key of session.rows.keys()) if (key.startsWith(`${runId}|`)) session.rows.delete(key);
  if (session.find?.key.startsWith(`${runId}|`)) session.find = null;
}

export function resetViewerSession(): void {
  session = fresh();
}
