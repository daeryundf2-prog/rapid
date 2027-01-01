import { verdictDisabledReason } from "../../../commands/verdict";
import type { Command } from "../../../contracts/command";
import type { MarkAction } from "../../../contracts/viewer";
import { type BatchAction, MARK_LABELS } from "../reviewActions";
import type { GridCommandHost } from "./host";
import { gridScopeContext, runGridVerdict } from "./run";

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
      h.openTagPrompt(ticked.some((r) => r.rowKey === row.rowKey) ? undefined : row.rowKey);
    },
  };
}
