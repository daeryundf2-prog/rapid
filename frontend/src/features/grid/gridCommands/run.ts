import { hiddenSelectionText, runVerdict } from "../../../commands/verdict";
import type { GridRow } from "../../../contracts/collection";
import type { CommandContext } from "../../../contracts/command";
import {
  type ApplyResult,
  applyNote,
  applyReviewAction,
  type BatchAction,
  MARK_LABELS,
  optimisticPatch,
  storeNotice,
} from "../reviewActions";
import type { GridCommandHost } from "./host";

/** The grid's own selection as the verdict scope's context (equal to the shell's mirror in the app). */
export function gridScopeContext(host: GridCommandHost, ctx: CommandContext): CommandContext {
  return {
    ...ctx,
    runId: host.runId ?? ctx.runId,
    // WHY: the scope names every selected evidence row, shown or not; passing only the loaded rows let one visible tick fall back to the viewer's row while the menu named the selection.
    selectedRowKeys: host.getSelectedKeys?.() ?? host.getSelectedRows().map((row) => row.rowKey),
  };
}

/** Batch bar / row menu verdict: the shared verdict flow (scope, advance, Z), errors as a toast. */
export async function runGridVerdict(
  host: GridCommandHost,
  action: BatchAction,
  ctx: CommandContext,
): Promise<void> {
  try {
    await runVerdict(null, action, { ctx: gridScopeContext(host, ctx) });
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    host.toast(`${MARK_LABELS[action]} 처리에 실패했습니다. ${reason}`, "error");
  }
}

// WHY: a selected evidence row without a source path has no file to copy; the manifest counts only the files sent, so the rows left out are named here.
function showExtracted(host: GridCommandHost, result: ApplyResult): void {
  if (result.extract) host.showExtract(result.extract);
  if (result.withoutPath)
    host.toast(
      `원본 경로가 없는 ${result.withoutPath.toLocaleString("ko-KR")}행은 추출하지 않았습니다.`,
      "info",
    );
}

/** Copy the given rows out of the evidence tree and hand the manifest to the shell. */
export async function runExtractRows(host: GridCommandHost, rows: GridRow[]): Promise<boolean> {
  if (rows.length === 0 || !host.runId) return false;
  try {
    const result = await applyReviewAction(host.runId, rows, "extract");
    showExtracted(host, result);
    return true;
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    host.toast(`${MARK_LABELS.extract} 처리에 실패했습니다. ${reason}`, "error");
    return false;
  }
}

/** WHY: evidence rows a filter hides keep their old note and tags, so the examiner is told how many were left out. */
function leftOut(host: GridCommandHost, rows: readonly GridRow[]): string {
  const text = hiddenSelectionText((host.getSelectedCount?.() ?? rows.length) - rows.length);
  return text && ` ${text}`;
}

/** Apply a batch mark with optimistic update + rollback and a Korean error toast. */
export async function runBatch(host: GridCommandHost, action: BatchAction, tag?: string): Promise<boolean> {
  return runMark(host, host.getSelectedRows(), action, tag);
}

async function runMark(
  host: GridCommandHost,
  rows: GridRow[],
  action: BatchAction,
  tag?: string,
): Promise<boolean> {
  if (rows.length === 0 || !host.runId) return false;
  const rollback =
    action === "extract"
      ? () => {}
      : host.patchRows(
          rows.map((r) => r.rowKey),
          optimisticPatch(action, tag),
        );
  try {
    const result = await applyReviewAction(host.runId, rows, action, { tag });
    if (result.extract) showExtracted(host, result);
    else
      host.toast(
        `${MARK_LABELS[action]}: ${result.applied}건 처리했습니다.${leftOut(host, rows)}${storeNotice(result)}`,
        "info",
      );
    return true;
  } catch (error) {
    rollback();
    const reason = error instanceof Error ? error.message : String(error);
    host.toast(`${MARK_LABELS[action]} 처리에 실패했습니다. ${reason}`, "error");
    return false;
  }
}

/** Batch note (X5): one note on every selected row, optimistic on `fields.note`. */
export async function runNote(host: GridCommandHost, note: string): Promise<boolean> {
  const rows = host.getSelectedRows();
  if (rows.length === 0 || !host.runId) return false;
  const text = note.trim();
  const rollback = host.patchRows(
    rows.map((r) => r.rowKey),
    (row) => ({ ...row, fields: { ...row.fields, note: text } }),
  );
  try {
    const result = await applyNote(host.runId, rows, text);
    host.toast(
      `메모: ${result.applied}건에 저장했습니다.${leftOut(host, rows)}${storeNotice(result)}`,
      "info",
    );
    return true;
  } catch (error) {
    rollback();
    const reason = error instanceof Error ? error.message : String(error);
    host.toast(`메모 저장에 실패했습니다. ${reason}`, "error");
    return false;
  }
}
