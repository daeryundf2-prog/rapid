import type { CollectionRef, GridRow } from "../../../contracts/collection";
import type { ViewerMode } from "../../../contracts/viewer";
import type { RowFocusRequest, RowFocusResult } from "../../review/rowSource";
import type { ColumnSpec } from "../types";

/** Everything the grid commands need from the live grid; read through a ref so commands stay stable. */
export interface GridCommandHost {
  reportDraft?: { reason: string; download: () => string | Promise<string> };
  exportIssue?: string;
  runId: string | null;
  collection: CollectionRef;
  getFocusedRow: () => GridRow | undefined;
  getSelectedRows: () => GridRow[];
  /** Publish the viewer target for a row (optionally with a preferred mode) and move focus to the viewer. */
  openRow: (row: GridRow, mode?: ViewerMode) => void;
  setFilter: (q: string) => void;
  navigate: (collection: CollectionRef, q?: string) => void;
  patchRows: (keys: string[], patch: (row: GridRow) => GridRow) => () => void;
  toast: (message: string, tone?: "error" | "info") => void;
  refetch: () => void;
  /** Open the export dialog on these rows. */
  openExport: (rows: GridRow[]) => void;
  openTagPrompt: (row?: string) => void;
  /** Visible column specs in display order (CSV export of the selection, AXIOM E3). */
  getExportColumns?: () => ColumnSpec[];
  /** Selected keys, loaded or not (getSelectedRows only returns loaded rows). */
  getSelectedCount?: () => number;
  getSelectedKeys?: () => string[];
  /** Move the focused row (verdict advance, J / K from the viewer, Z back to the judged row). */
  moveFocus?: (request: RowFocusRequest) => RowFocusResult;
  judged?: (keys: readonly string[]) => void;
  clearSelection?: () => void;
  setSelection?: (keys: string[]) => void;
  isShown?: (key: string) => boolean;
}

export const NO_ROW = "행을 먼저 선택하세요.";

export const NO_SELECTION = "선택된 행이 없습니다.";

export const NO_PATH = "원본 경로가 없는 행입니다.";

export function shownSelectedRows(host: GridCommandHost): GridRow[] {
  const rows = host.getSelectedRows();
  return host.isShown ? rows.filter((row) => host.isShown?.(row.rowKey)) : rows;
}

export function rowMenuTargets(host: GridCommandHost): GridRow[] {
  const row = host.getFocusedRow();
  if (!row) return [];
  const ticked = shownSelectedRows(host);
  return ticked.some((r) => r.rowKey === row.rowKey) ? ticked : [row];
}
