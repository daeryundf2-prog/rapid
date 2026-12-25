import type { RunExtractResult } from "../../../api/extract";
import type { CollectionRef, GridRow } from "../../../contracts/collection";
import type { ViewerMode } from "../../../contracts/viewer";
import type { RowFocusRequest, RowFocusResult } from "../../review/rowSource";
import { EXTRACT_LIMIT } from "../reviewActions";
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
  /** Show the extract manifest summary + download button. */
  showExtract: (result: RunExtractResult) => void;
  openTagPrompt: () => void;
  runIsActive: boolean;
  /** Visible column specs in display order (CSV export of the selection, AXIOM E3). */
  getExportColumns?: () => ColumnSpec[];
  /** Selected keys, loaded or not (getSelectedRows only returns loaded rows). */
  getSelectedCount?: () => number;
  /** WHY: selected keys, loaded and shown or not, because the verdict scope counts and names the hidden ones. */
  getSelectedKeys?: () => string[];
  /** Move the focused row (verdict advance, J / K from the viewer, Z back to the judged row). */
  moveFocus?: (request: RowFocusRequest) => RowFocusResult;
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

export function extractDisabledReason(host: GridCommandHost, rows: readonly GridRow[]): string | undefined {
  if (host.exportIssue) return host.exportIssue;
  const paths = new Set(rows.map((r) => r.sourcePath).filter(Boolean));
  if (paths.size === 0) return NO_PATH;
  if (paths.size > EXTRACT_LIMIT) return `한 번에 ${EXTRACT_LIMIT}건까지 추출할 수 있습니다.`;
  return undefined;
}
