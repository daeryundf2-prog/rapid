import { useEffect, useRef } from "react";
import { verdictDisabledReason } from "../../../commands/verdict";
import type { GridRow } from "../../../contracts/collection";
import type { Command, CommandContext } from "../../../contracts/command";
import type { MarkAction, ViewerMode } from "../../../contracts/viewer";
import { shownPath } from "../../../state/evidenceView";
import { useAppStore } from "../../../state/store";
import { writeClipboard } from "../../../utils/clipboard";
import { caseRoute, otherCaseIds } from "../../analysis/crossCase";
import { citationDisabledReason, resolveCaseLink } from "../../case/caseLink";
import { buildReviewToolGridCommands } from "../../review/gridTools";
import { registerRowSource } from "../../review/rowSource";
import { PIVOT_LABELS, PIVOT_ORDER, PIVOT_SHORTCUTS, type PivotId, recordPivots } from "../../viewer/pivots";
import { cachedSourceRow } from "../../viewer/sourceRecord";
import { registerCommand, registerLocalCommand } from "../adapter";
import { baseName, isRecord } from "../columns/common";
import { type BatchAction, MARK_LABELS } from "../reviewActions";
import {
  extractDisabledReason,
  type GridCommandHost,
  NO_PATH,
  NO_ROW,
  NO_SELECTION,
  shownSelectedRows,
} from "./host";
import { buildRowOcrCommand, OCR_SELECTED_COMMAND, ocrCommand } from "./ocr";
import {
  buildRowExtractCommand,
  buildRowMarkCommands,
  buildRowTagCommand,
  ROW_MARK_ACTIONS,
} from "./rowMenu";
import { citationText } from "./rowTarget";
import { gridScopeContext, runBatch, runGridVerdict } from "./run";

export const BATCH_ACTIONS: BatchAction[] = [
  "relevant",
  "needs-review",
  "excluded",
  "include-in-report",
  "bookmark",
  "tag",
  "extract",
];

export const OPEN_OTHER_CASE_COMMAND = "grid.openOtherCase";

export const NO_OTHER_CASE_REASON = "다른 케이스에 나타난 지표 행이 아닙니다.";

/** Other runs a cross-case result row points at (empty for every other row). */
export function otherCasesOf(row: GridRow, runId: string | null): string[] {
  if (row.ref.collection !== "analysis" || row.fields.kind !== "cross-case") return [];
  return otherCaseIds(isRecord(row.fields.details) ? row.fields.details : {}, runId);
}

export function batchCommandId(action: BatchAction): string {
  return `grid.batch.${action}`;
}

/** Verdicts the batch bar shows: the same commands as R / I / X / B (one scope, one write path). */
const VERDICT_ACTIONS: ReadonlySet<BatchAction> = new Set(ROW_MARK_ACTIONS);

function batchCommand(action: BatchAction, host: () => GridCommandHost): Command {
  const verdict = VERDICT_ACTIONS.has(action);
  return {
    id: batchCommandId(action),
    label: MARK_LABELS[action],
    group: action === "extract" ? "export" : "review",
    icon: action === "extract" ? "download" : action,
    disabledReason: (ctx) => {
      const h = host();
      const rows = h.getSelectedRows();
      if (rows.length === 0) return NO_SELECTION;
      if (!h.runId) return "열린 케이스가 없습니다.";
      if (verdict) {
        if ((h.getSelectedCount?.() ?? rows.length) < 2) return BATCH_NEEDS_TWO;
        return verdictDisabledReason(action as MarkAction, gridScopeContext(h, ctx));
      }
      const shown = shownSelectedRows(h);
      if (shown.length === 0) return NO_SELECTION;
      return action === "extract" ? extractDisabledReason(h, shown) : undefined;
    },
    run: async (ctx) => {
      const h = host();
      if (action === "tag") {
        h.openTagPrompt();
        return;
      }
      if (verdict) {
        await runGridVerdict(h, action, ctx);
        return;
      }
      await runBatch(h, action);
    },
  };
}

function pivotCommand(id: PivotId, host: () => GridCommandHost): Command {
  const pivotOf = () => {
    const row = host().getFocusedRow();
    if (!row) return undefined;
    const runId = host().runId ?? "";
    // A timeline event's decoded source record (once the viewer loaded it) fills 같은 대상.
    return recordPivots(row, runId, useAppStore.getState().route.tz, cachedSourceRow(row, runId)).find(
      (p) => p.id === id,
    );
  };
  return {
    id: pivotCommandId(id),
    label: PIVOT_LABELS[id],
    group: "grid",
    // ±5분 · 같은 대상 · 같은 원본 have keys (F19); the viewer's pivot strip shows them.
    ...(PIVOT_SHORTCUTS[id] ? { shortcut: PIVOT_SHORTCUTS[id] } : {}),
    icon:
      id === "timeline-window"
        ? "clock"
        : id === "matched-event" || id === "source-artifact"
          ? "external"
          : "filter",
    disabledReason: () => {
      if (!host().getFocusedRow()) return NO_ROW;
      return pivotOf()?.reason;
    },
    run: () => {
      const route = pivotOf()?.route;
      if (route) useAppStore.getState().navigate(route);
    },
  };
}

export function buildGridCommands(hostRef: { current: GridCommandHost }): Command[] {
  const host = () => hostRef.current;
  const focused = () => host().getFocusedRow();

  const rowDisabled =
    (needsPath: boolean) =>
    (_ctx: CommandContext): string | undefined => {
      const row = focused();
      if (!row) return NO_ROW;
      if (needsPath && !row.sourcePath) return NO_PATH;
      return undefined;
    };

  const open = (mode?: ViewerMode) => () => {
    const row = focused();
    if (row) host().openRow(row, mode);
  };

  const commands: Command[] = [
    {
      id: "grid.openSource",
      label: "원본 보기",
      group: "grid",
      icon: "file",
      disabledReason: rowDisabled(true),
      run: open("source"),
    },
    {
      id: "grid.openHex",
      label: "헥스로 보기",
      group: "grid",
      icon: "hex",
      disabledReason: rowDisabled(true),
      run: open("hex"),
    },
    {
      id: "grid.copyPath",
      label: "경로 복사",
      group: "grid",
      icon: "copy",
      disabledReason: rowDisabled(true),
      run: async () => {
        const row = focused();
        if (!row?.sourcePath) return;
        await writeClipboard(shownPath(row.sourcePath));
        host().toast("경로를 복사했습니다.", "info");
      },
    },
    {
      id: "grid.copyCitation",
      label: "인용 복사",
      group: "grid",
      icon: "quote",
      // 사건=…/증거=… prefix: blocked until the run's case link is known (never copied without it).
      disabledReason: (ctx) => rowDisabled(false)(ctx) ?? citationDisabledReason(ctx.runId),
      run: async (ctx) => {
        const row = focused();
        if (!row) return;
        await resolveCaseLink(ctx.runId);
        await writeClipboard(citationText(row, ctx.runId));
        host().toast("인용을 복사했습니다.", "info");
      },
    },
    {
      id: "grid.showInTimeline",
      label: "타임라인에서 보기",
      group: "grid",
      icon: "timeline",
      disabledReason: rowDisabled(true),
      run: () => {
        const row = focused();
        if (row?.sourcePath) host().navigate({ id: "timeline" }, baseName(row.sourcePath));
      },
    },
    {
      id: "grid.sameSource",
      label: "같은 출처 행",
      group: "grid",
      icon: "filter",
      disabledReason: rowDisabled(true),
      run: () => {
        const row = focused();
        if (row?.sourcePath) host().setFilter(shownPath(row.sourcePath));
      },
    },
    {
      // Cross-case result rows: open the (first) other case the indicator occurs in.
      id: OPEN_OTHER_CASE_COMMAND,
      label: "다른 케이스에서 열기",
      group: "grid",
      icon: "external",
      disabledReason: () => {
        const row = focused();
        if (!row) return NO_ROW;
        return otherCasesOf(row, host().runId).length ? undefined : NO_OTHER_CASE_REASON;
      },
      run: () => {
        const row = focused();
        if (!row) return;
        const [first] = otherCasesOf(row, host().runId);
        const details = isRecord(row.fields.details) ? row.fields.details : {};
        if (first) useAppStore.getState().navigate(caseRoute(details, first));
      },
    },
  ];

  // Palette / BatchBar: the ticked rows, else the focused row. The row menu has its own entry
  // (ROW_OCR_COMMAND) that targets the right-clicked row instead (review #99 P2).
  const ocrRows = (): GridRow[] => {
    if (host().getSelectedRows().length) return shownSelectedRows(host());
    const row = focused();
    return row ? [row] : [];
  };
  commands.push(ocrCommand(OCR_SELECTED_COMMAND, host, ocrRows, NO_SELECTION));

  for (const action of BATCH_ACTIONS) commands.push(batchCommand(action, host));
  // Pivots (viewer redesign §5): same list as the viewer "⋯" menu, on the focused row.
  for (const id of PIVOT_ORDER) commands.push(pivotCommand(id, host));
  return commands;
}

export function pivotCommandId(id: PivotId): string {
  return `grid.pivot.${id}`;
}

export const BATCH_NEEDS_TWO =
  "두 행 이상 선택했을 때 씁니다. 한 행은 R · I · X · B 키나 행 메뉴로 판정하세요.";

/** Register every grid.* command while the grid is mounted. */
export function useGridCommands(host: GridCommandHost): void {
  const hostRef = useRef(host);
  hostRef.current = host;
  useEffect(() => {
    const unregister = [
      ...buildGridCommands(hostRef).map(registerCommand),
      ...buildRowMarkCommands(hostRef).map(registerLocalCommand),
      registerLocalCommand(buildRowOcrCommand(hostRef)),
      registerLocalCommand(buildRowExtractCommand(hostRef)),
      registerLocalCommand(buildRowTagCommand(hostRef)),
      ...buildReviewToolGridCommands(hostRef).map(registerCommand),
      // Shell review tools (verdict keys, tag propagation, digit keys) read the list through this.
      registerRowSource({
        getSelectedRows: () => hostRef.current.getSelectedRows(),
        getFocusedRow: () => hostRef.current.getFocusedRow(),
        patchRows: (keys, patch) => hostRef.current.patchRows(keys, patch),
        refetch: () => hostRef.current.refetch(),
        moveFocus: (request) => hostRef.current.moveFocus?.(request) ?? "end",
        judged: (keys) => hostRef.current.judged?.(keys),
        clearSelection: () => hostRef.current.clearSelection?.(),
        setSelection: (keys) => hostRef.current.setSelection?.(keys),
        isShown: (key) => hostRef.current.isShown?.(key) ?? true,
      }),
    ];
    return () => {
      for (const off of unregister) off();
    };
  }, []);
}
