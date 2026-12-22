import { verdictDisabledReason } from "../../../commands/verdict";
import type { Command } from "../../../contracts/command";
import type { MarkAction } from "../../../contracts/viewer";
import { type BatchAction, EXTRACT_LIMIT, MARK_LABELS } from "../reviewActions";
import { type GridCommandHost, NO_PATH, NO_ROW } from "./host";
import { gridScopeContext, runExtractRows, runGridVerdict } from "./run";

/** Review items of the row menu (always listed; disabled with a reason when they cannot run). */
export const ROW_MARK_ACTIONS: BatchAction[] = [
  "relevant",
  "needs-review",
  "excluded",
  "include-in-report",
  "bookmark",
];

export function rowMarkCommandId(action: BatchAction): string {
  return `grid.row.${action}`;
}

const ROW_MARK_LABELS: Partial<Record<BatchAction, string>> = {
  relevant: "관련 있음 표시",
  "needs-review": "재검토 표시",
  excluded: "제외 표시",
  "include-in-report": "보고서 포함 표시",
  bookmark: "북마크",
};

/**
 * Row-menu review commands (grid-local): the same scope and write path as R / X / I / B
 * (`reviewScope()`), so the menu's key hints tell the truth; the menu names the scope above them.
 */
export function buildRowMarkCommands(hostRef: { current: GridCommandHost }): Command[] {
  const host = () => hostRef.current;
  return ROW_MARK_ACTIONS.map(
    (action): Command => ({
      id: rowMarkCommandId(action),
      label: ROW_MARK_LABELS[action] ?? MARK_LABELS[action],
      group: "review",
      icon: action === "bookmark" ? "bookmark" : "flag",
      disabledReason: (ctx) => {
        const h = host();
        if (!h.runId) return "열린 케이스가 없습니다.";
        return verdictDisabledReason(action as MarkAction, gridScopeContext(h, ctx));
      },
      run: async (ctx) => {
        await runGridVerdict(host(), action, ctx);
      },
    }),
  );
}

/** Row menu "선택 행 추출": the right-clicked row, or every ticked row when it is one of them. */
export const ROW_EXTRACT_COMMAND = "grid.row.extract";

export function buildRowExtractCommand(hostRef: { current: GridCommandHost }): Command {
  const host = () => hostRef.current;
  // Right-clicking a ticked row extracts the ticks; right-clicking an unticked row extracts
  // only that row, so earlier ticks never ride along unannounced (same rule as grid.row.ocr).
  const targets = () => {
    const h = host();
    const row = h.getFocusedRow();
    if (!row) return [];
    const ticked = h.getSelectedRows();
    return ticked.some((r) => r.rowKey === row.rowKey) ? ticked : [row];
  };
  return {
    id: ROW_EXTRACT_COMMAND,
    label: "선택 행 추출",
    group: "export",
    icon: "download",
    disabledReason: () => {
      const h = host();
      if (!h.runId) return "열린 케이스가 없습니다.";
      const rows = targets();
      if (rows.length === 0) return NO_ROW;
      if (h.exportIssue) return h.exportIssue;
      if (!rows.some((r) => r.sourcePath)) return NO_PATH;
      if (new Set(rows.map((r) => r.sourcePath).filter(Boolean)).size > EXTRACT_LIMIT)
        return `한 번에 ${EXTRACT_LIMIT}건까지 추출할 수 있습니다.`;
      return undefined;
    },
    run: async () => {
      await runExtractRows(host(), targets());
    },
  };
}

/** Row menu "태그": tags the right-clicked row (or the ticks that include it) through the prompt. */
export const ROW_TAG_COMMAND = "grid.row.tag";

export function buildRowTagCommand(hostRef: { current: GridCommandHost }): Command {
  const host = () => hostRef.current;
  return {
    id: ROW_TAG_COMMAND,
    label: "태그",
    group: "review",
    icon: "tag",
    disabledReason: () => (host().runId ? undefined : "열린 케이스가 없습니다."),
    run: async () => {
      const h = host();
      const row = h.getFocusedRow();
      if (!row) return;
      const ticked = h.getSelectedRows();
      if (!ticked.some((r) => r.rowKey === row.rowKey)) h.setSelection?.([row.rowKey]);
      h.openTagPrompt();
    },
  };
}
