import type { GridRow } from "../../../contracts/collection";
import type { Command } from "../../../contracts/command";
import { type GridCommandHost, NO_ROW, NO_SELECTION, rowMenuTargets } from "./host";

/** Batch bar and palette: the ticked rows, else the focused row. */
export const EXPORT_SELECTED_COMMAND = "grid.exportSelection";
/** Row menu: the right-clicked row, or every ticked row when it is one of them. */
export const ROW_EXPORT_COMMAND = "grid.row.export";

export function exportCommand(
  id: string,
  host: () => GridCommandHost,
  rows: () => GridRow[],
  emptyReason: string,
): Command {
  return {
    id,
    label: "선택 항목 내보내기…",
    group: "export",
    icon: "download",
    disabledReason: () => {
      const h = host();
      if (!h.runId) return "열린 케이스가 없습니다.";
      return rows().length === 0 ? emptyReason : h.exportIssue;
    },
    run: () => host().openExport(rows()),
  };
}

export function buildExportCommand(host: () => GridCommandHost, rows: () => GridRow[]): Command {
  return exportCommand(EXPORT_SELECTED_COMMAND, host, rows, NO_SELECTION);
}

export function buildRowExportCommand(hostRef: { current: GridCommandHost }): Command {
  const host = () => hostRef.current;
  return exportCommand(ROW_EXPORT_COMMAND, host, () => rowMenuTargets(host()), NO_ROW);
}
