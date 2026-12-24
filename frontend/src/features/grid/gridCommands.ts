import { useEffect, useRef } from "react";
import type { RunExtractResult } from "../../api/extract";
import { runVerdict, SELECTION_SCOPE_MIN, verdictDisabledReason } from "../../commands/verdict";
import type { CollectionRef, GridRow } from "../../contracts/collection";
import type { Command, CommandContext } from "../../contracts/command";
import type { MarkAction, ViewerMode, ViewerTarget } from "../../contracts/viewer";
import { useAppStore } from "../../state/store";
import { copyText } from "../../utils/clipboard";
import { runDisabledReason } from "../analysis/commands";
import { caseRoute, otherCaseIds } from "../analysis/crossCase";
import { useAnalysisStore } from "../analysis/store";
import { caseCitationParts, citationDisabledReason, resolveCaseLink } from "../case/caseLink";
import { buildReviewToolGridCommands } from "../review/gridTools";
import { type RowFocusRequest, type RowFocusResult, registerRowSource } from "../review/rowSource";
import { recordCitationParts } from "../viewer/citation";
import { PIVOT_LABELS, PIVOT_ORDER, PIVOT_SHORTCUTS, type PivotId, recordPivots } from "../viewer/pivots";
import { cachedSourceRow } from "../viewer/sourceRecord";
import { registerCommand, registerLocalCommand } from "./adapter";
import { baseName, currentTimezone, isRecord } from "./columns/common";
import {
  type ApplyResult,
  applyNote,
  applyReviewAction,
  type BatchAction,
  EXTRACT_LIMIT,
  MARK_LABELS,
  optimisticPatch,
  storeNotice,
} from "./reviewActions";
import type { ColumnSpec } from "./types";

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
  getSelectedKeys?: () => string[];
  /** Move the focused row (verdict advance, J / K from the viewer, Z back to the judged row). */
  moveFocus?: (request: RowFocusRequest) => RowFocusResult;
  clearSelection?: () => void;
  setSelection?: (keys: string[]) => void;
  isShown?: (key: string) => boolean;
}

export function buildViewerTarget(runId: string, row: GridRow, mode?: ViewerMode): ViewerTarget {
  const highlight = row.fields.highlight as ViewerTarget["highlight"] | undefined;
  // Rows that point at a decoded record open on it first (meta), hex second (F18): artifact rows,
  // and timeline events that carry their source artifact record.
  const isArtifact =
    row.ref.collection === "artifacts" ||
    row.ref.locator.startsWith("/artifacts/") ||
    (row.ref.collection === "timeline" && isRecord(row.fields.sourceRecord));
  // Rows may ask for a mode (analysis carve hits open their source in hex at the offset).
  const rowMode =
    typeof row.fields.viewerMode === "string" ? (row.fields.viewerMode as ViewerMode) : undefined;
  const preferred = mode ?? rowMode ?? (isArtifact ? "meta" : undefined);
  return {
    ref: row.ref,
    runId,
    sourcePath: row.sourcePath,
    ...(row.fields.isDirectory === true ? { isDirectory: true, preferredMode: "meta" as const } : {}),
    ...(preferred && row.fields.isDirectory !== true ? { preferredMode: preferred } : {}),
    ...(highlight ? { highlight } : {}),
  };
}

/**
 * Display index a RowFocusRequest lands on, else why not: "end" (no such row: end of the list,
 * none unjudged, the key is not in the list) or "unloaded" (the 미판정 search reached rows not
 * loaded yet; `rowAt` returns undefined for those — it stops there instead of guessing).
 */
export function rowFocusTarget(
  request: RowFocusRequest,
  focus: number,
  count: number,
  rowAt: (index: number) => GridRow | undefined,
): number | "end" | "unloaded" {
  if (count === 0) return "end";
  if (request.key !== undefined) {
    for (let i = 0; i < count; i += 1) if (rowAt(i)?.rowKey === request.key) return i;
    return "end";
  }
  let from = Math.max(focus, 0);
  const after = request.after?.length ? new Set(request.after) : null;
  if (after) {
    let seen = 0;
    for (let i = 0; i < count && seen < after.size; i += 1) {
      const key = rowAt(i)?.rowKey;
      if (key !== undefined && after.has(key)) {
        from = i;
        seen += 1;
      }
    }
  }
  if (request.unreviewed) {
    for (let i = from + 1; i < count; i += 1) {
      const row = rowAt(i);
      if (!row) return "unloaded";
      if (!row.reviewStatus && !after?.has(row.rowKey)) return i;
    }
    return "end";
  }
  const next = from + (request.step ?? 1);
  return next < 0 || next >= count ? "end" : next;
}

/** How far a followed row may have shifted (rows judged out of a filtered list in one batch). */
const FOLLOW_WINDOW = 512;

/**
 * The display index of the row the list moved to by key (verdict advance, review P1-2): when
 * judged rows leave a filtered / status-sorted list the rows below shift up, so the position the
 * cursor was given now holds another row. Finds `key` near `focus` (nearest first); `focus` when
 * the row is still there or gone.
 */
export function followFocusKey(
  key: string,
  focus: number,
  count: number,
  rowAt: (index: number) => GridRow | undefined,
): number {
  if (focus < 0 || rowAt(focus)?.rowKey === key) return focus;
  for (let d = 1; d <= FOLLOW_WINDOW; d += 1) {
    if (focus - d >= 0 && rowAt(focus - d)?.rowKey === key) return focus - d;
    if (focus + d < count && rowAt(focus + d)?.rowKey === key) return focus + d;
    if (focus - d < 0 && focus + d >= count) break;
  }
  return focus;
}

/**
 * Grid citation: (사건 번호 · 증거 번호 when the run belongs to a case), path, locator, (container)
 * sha256, then the record id and record time.
 */
export function citationText(row: GridRow, runId?: string | null): string {
  const parts = [
    ...caseCitationParts(runId),
    row.sourcePath ?? row.title,
    `[${row.ref.collection}:${row.ref.locator}]`,
  ];
  if (row.sha256)
    parts.push(`${row.ref.collection === "artifacts" ? "컨테이너 sha256" : "sha256"}=${row.sha256}`);
  const record = recordCitationParts(row, currentTimezone());
  if (record.length) parts.push(...record);
  else if (row.timestamp) parts.push(row.timestamp);
  return parts.join(" ");
}

export { copyText };

const NO_ROW = "행을 먼저 선택하세요.";
const NO_SELECTION = "선택된 행이 없습니다.";
const NO_PATH = "원본 경로가 없는 행입니다.";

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

/** "선택 행 OCR 실행" (plan analysis-workbench-p1 §3.2 ocr-batch `target.locators`). */
export const OCR_SELECTED_COMMAND = "grid.ocrSelected";
/** The row menu's OCR entry: the right-clicked row, or the selection only when it holds that row. */
export const ROW_OCR_COMMAND = "grid.row.ocr";
export const OCR_NO_IMAGE_REASON = "선택한 행에 이미지가 없습니다.";
export const OCR_COLLECTION_REASON = "파일·아티팩트 목록에서만 선택 행 OCR을 실행할 수 있습니다.";
export const OCR_MAX_IMAGES = 1000;
export const OCR_TOO_MANY_REASON = "한 번에 1,000장까지 OCR할 수 있습니다";
/** The media collector's decoded-picture type (`media-image-unreadable` / video / audio rows are not OCR input). */
const IMAGE_ARTIFACT_TYPES = new Set(["media-image"]);

const IMAGE_EXTENSIONS = new Set(["jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic"]);

/**
 * OCR locator of an image row: files → `/candidates/<n>`, media-image artifacts →
 * `/artifacts/<n>`; null for anything else.
 */
export function ocrLocatorOf(row: GridRow): string | null {
  const extOf = (value: string | null | undefined) =>
    /\.([A-Za-z0-9]+)$/.exec(value ?? "")?.[1]?.toLowerCase() ?? "";
  if (row.ref.collection === "artifacts") {
    if (row.ref.kind !== "media-image" || !/^\/artifacts\/\d+$/.test(row.ref.locator)) return null;
    // Only picture rows: an image artifact type, or an image file extension.
    const type = row.artifactType ?? "";
    const pictured = type ? IMAGE_ARTIFACT_TYPES.has(type) : IMAGE_EXTENSIONS.has(extOf(row.sourcePath));
    return pictured ? row.ref.locator : null;
  }
  if (row.ref.collection !== "files" || !/^\/candidates\/\d+$/.test(row.ref.locator)) return null;
  const field = typeof row.fields.extension === "string" ? row.fields.extension : "";
  const ext = (field || /\.([A-Za-z0-9]+)$/.exec(row.sourcePath ?? row.title)?.[1] || "")
    .replace(/^\./, "")
    .toLowerCase();
  return IMAGE_EXTENSIONS.has(ext) ? row.ref.locator : null;
}

/** An OCR command over `rows()` (image rows only, deduplicated locators). */
function ocrCommand(
  id: string,
  host: () => GridCommandHost,
  rows: () => GridRow[],
  emptyReason: string,
): Command {
  const locators = () =>
    new Set(
      rows()
        .map(ocrLocatorOf)
        .filter((l): l is string => l !== null),
    );
  return {
    id,
    label: "선택 행 OCR 실행",
    group: "grid",
    icon: "image",
    disabledReason: (ctx) => {
      const h = host();
      if (!h.runId) return "열린 케이스가 없습니다.";
      if (h.collection.id !== "files" && h.collection.id !== "artifacts") return OCR_COLLECTION_REASON;
      if (rows().length === 0) return emptyReason;
      const images = locators();
      if (images.size === 0) return OCR_NO_IMAGE_REASON;
      if (images.size > OCR_MAX_IMAGES) return OCR_TOO_MANY_REASON;
      return runDisabledReason("ocr-batch", { runId: ctx.runId ?? h.runId });
    },
    run: () => {
      const images = [...locators()];
      if (images.length)
        useAnalysisStore.getState().openDialog({ kind: "ocr-batch", preset: { locators: images } });
    },
  };
}

export function batchCommandId(action: BatchAction): string {
  return `grid.batch.${action}`;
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
        await copyText(row.sourcePath);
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
        await copyText(citationText(row, ctx.runId));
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
        if (row?.sourcePath) host().setFilter(row.sourcePath);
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
    const selected = host().getSelectedRows();
    if (selected.length) return selected;
    const row = focused();
    return row ? [row] : [];
  };
  commands.push(ocrCommand(OCR_SELECTED_COMMAND, host, ocrRows, NO_SELECTION));

  /** Verdicts the batch bar shows: the same commands as R / I / X / B (one scope, one write path). */
  const VERDICT_ACTIONS: ReadonlySet<BatchAction> = new Set(ROW_MARK_ACTIONS);
  for (const action of BATCH_ACTIONS) {
    const verdict = VERDICT_ACTIONS.has(action);
    commands.push({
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
          if (rows.length < SELECTION_SCOPE_MIN) return BATCH_NEEDS_TWO;
          return verdictDisabledReason(action as MarkAction, gridScopeContext(h, ctx));
        }
        if (action === "extract") {
          if (h.exportIssue) return h.exportIssue;
          const paths = new Set(rows.map((r) => r.sourcePath).filter(Boolean));
          if (paths.size === 0) return NO_PATH;
          if (paths.size > EXTRACT_LIMIT) return `한 번에 ${EXTRACT_LIMIT}건까지 추출할 수 있습니다.`;
        }
        return undefined;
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
    });
  }
  // Pivots (viewer redesign §5): same list as the viewer "⋯" menu, on the focused row.
  for (const id of PIVOT_ORDER) {
    const pivotOf = () => {
      const row = focused();
      if (!row) return undefined;
      const runId = host().runId ?? "";
      // A timeline event's decoded source record (once the viewer loaded it) fills 같은 대상.
      return recordPivots(row, runId, useAppStore.getState().route.tz, cachedSourceRow(row, runId)).find(
        (p) => p.id === id,
      );
    };
    commands.push({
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
        if (!focused()) return NO_ROW;
        return pivotOf()?.reason;
      },
      run: () => {
        const route = pivotOf()?.route;
        if (route) useAppStore.getState().navigate(route);
      },
    });
  }
  return commands;
}

export function pivotCommandId(id: PivotId): string {
  return `grid.pivot.${id}`;
}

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

/** The grid's own selection as the verdict scope's context (equal to the shell's mirror in the app). */
function gridScopeContext(host: GridCommandHost, ctx: CommandContext): CommandContext {
  return {
    ...ctx,
    runId: host.runId ?? ctx.runId,
    // WHY: the scope names every selected evidence row, shown or not; passing only the loaded rows let one visible tick fall back to the viewer's row while the menu named the selection.
    selectedRowKeys: host.getSelectedKeys?.() ?? host.getSelectedRows().map((row) => row.rowKey),
  };
}

export const BATCH_NEEDS_TWO =
  "두 행 이상 선택했을 때 씁니다. 한 행은 R · I · X · B 키나 행 메뉴로 판정하세요.";

/** Batch bar / row menu verdict: the shared verdict flow (scope, advance, Z), errors as a toast. */
async function runGridVerdict(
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

/**
 * The row menu's "선택 행 OCR 실행" (grid-local): the right-clicked row, or every ticked row when
 * the right-clicked row is one of them; right-clicking an unticked row never runs OCR on earlier
 * ticks (review #99 P2). The rule is spelled out here (not shared with the review items) because
 * the review items' own targeting is being reworked separately (#106 reviewScope).
 */
export function buildRowOcrCommand(hostRef: { current: GridCommandHost }): Command {
  const host = () => hostRef.current;
  return ocrCommand(
    ROW_OCR_COMMAND,
    host,
    () => {
      const h = host();
      const row = h.getFocusedRow();
      if (!row) return [];
      const ticked = h.getSelectedRows();
      return ticked.some((r) => r.rowKey === row.rowKey) ? ticked : [row];
    },
    NO_ROW,
  );
}

/** Row menu "선택 행 추출": the right-clicked row, or every ticked row when it is one of them. */
export const ROW_EXTRACT_COMMAND = "grid.row.extract";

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
      host.toast(`${MARK_LABELS[action]}: ${result.applied}건 처리했습니다.${storeNotice(result)}`, "info");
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
    host.toast(`메모: ${result.applied}건에 저장했습니다.${storeNotice(result)}`, "info");
    return true;
  } catch (error) {
    rollback();
    const reason = error instanceof Error ? error.message : String(error);
    host.toast(`메모 저장에 실패했습니다. ${reason}`, "error");
    return false;
  }
}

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
