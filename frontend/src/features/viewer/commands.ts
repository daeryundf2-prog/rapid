/**
 * Viewer commands. The toolbar buttons are views of these Commands, and the
 * same objects are registered with the command registry (palette/keymap).
 */

import { type Command, KEY_MAP } from "../../contracts/command";
import type { MarkAction, ViewerTarget } from "../../contracts/viewer";
import { citationDisabledReason } from "../case/caseLink";
import { MARK_LABELS, MARK_ORDER, markDisabledReason } from "./citation";
import { isIndexedDocument } from "./fileSource";
import { REASONS } from "./modes";

export const NO_TARGET_REASON = "뷰어에 표시된 행이 없습니다.";

export interface ViewerController {
  getTarget(): ViewerTarget | null;
  sourceReason(): string | undefined;
  openOriginal(): Promise<void>;
  copyHash(): Promise<void>;
  copyPath(): Promise<void>;
  copyCitation(): Promise<void>;
  /** Whole decoded record of the viewer row as JSON (menu + palette). */
  copyRecordJson(): Promise<void>;
  /** Korean reason the record JSON cannot be copied (no row, record still loading). */
  recordJsonReason(): string | undefined;
  mark(action: MarkAction): Promise<void>;
  back(): void;
  forward(): void;
  canBack(): boolean;
  canForward(): boolean;
}

export const VIEWER_COMMAND_IDS = {
  openOriginal: "viewer.open-original",
  hash: "viewer.hash",
  copyPath: "viewer.copy-path",
  cite: "viewer.cite",
  recordJson: "viewer.copyRecordJson",
  back: "viewer.back",
  forward: "viewer.forward",
  mark: (action: MarkAction) => `viewer.mark.${action}`,
} as const;

/** WHY: The feature map and toolbar must agree on which verdicts are not in the viewer menu. */
export const HEADER_VERDICTS: readonly string[] = ["relevant", "needs-review", "excluded", "bookmark"];

/** Emitted by "같은 출처의 다른 행"; handled by the grid/tree streams. */
export const ROWS_FOR_SOURCE_COMMAND = "navigate.rows-for-source";

export function buildViewerCommands(controller: ViewerController): Command[] {
  const needsTarget = () => (controller.getTarget() ? undefined : NO_TARGET_REASON);
  const needsPath = () => {
    const target = controller.getTarget();
    if (!target) return NO_TARGET_REASON;
    return target.sourcePath ? undefined : REASONS.noPath;
  };
  const needsAvailableSource = () => {
    const target = controller.getTarget();
    if (!target) return NO_TARGET_REASON;
    if (!target.sourcePath && !isIndexedDocument(target)) return REASONS.noPath;
    return target.isDirectory ? REASONS.directory : controller.sourceReason();
  };
  const commands: Command[] = [
    {
      id: VIEWER_COMMAND_IDS.openOriginal,
      label: "원본 열기",
      group: "viewer",
      icon: "external",
      disabledReason: needsAvailableSource,
      run: () => controller.openOriginal(),
    },
    {
      id: VIEWER_COMMAND_IDS.hash,
      label: "해시 복사 (SHA-256)",
      group: "viewer",
      icon: "hash",
      disabledReason: needsAvailableSource,
      run: () => controller.copyHash(),
    },
    {
      id: VIEWER_COMMAND_IDS.copyPath,
      label: "경로 복사",
      group: "viewer",
      icon: "copy",
      disabledReason: needsPath,
      run: () => controller.copyPath(),
    },
    {
      id: VIEWER_COMMAND_IDS.cite,
      label: "인용 복사",
      group: "viewer",
      icon: "quote",
      // 사건=…/증거=… prefix: blocked while the main window is still loading the run's case link.
      disabledReason: () => needsTarget() ?? citationDisabledReason(controller.getTarget()?.runId),
      run: () => controller.copyCitation(),
    },
    {
      // A registered command, not a menu-only entry: the 복사 level of the ⋯ menu holds it, and
      // the palette reaches it from anywhere (console complexity review).
      id: VIEWER_COMMAND_IDS.recordJson,
      label: "레코드 JSON 복사",
      group: "viewer",
      icon: "copy",
      disabledReason: () => controller.recordJsonReason(),
      run: () => controller.copyRecordJson(),
    },
    {
      id: VIEWER_COMMAND_IDS.back,
      label: "뷰어 이전 대상",
      group: "viewer",
      shortcut: KEY_MAP.viewerBack,
      icon: "arrow-left",
      disabledReason: () => (controller.canBack() ? undefined : "이전에 본 대상이 없습니다."),
      run: () => controller.back(),
    },
    {
      id: VIEWER_COMMAND_IDS.forward,
      label: "뷰어 다음 대상",
      group: "viewer",
      shortcut: KEY_MAP.viewerForward,
      icon: "arrow-right",
      disabledReason: () => (controller.canForward() ? undefined : "다음 대상이 없습니다."),
      run: () => controller.forward(),
    },
  ];
  for (const action of MARK_ORDER) {
    commands.push({
      id: VIEWER_COMMAND_IDS.mark(action),
      label: `표시: ${MARK_LABELS[action]}`,
      group: "review",
      icon: action === "bookmark" ? "bookmark" : "flag",
      disabledReason: () => markDisabledReason(controller.getTarget(), action) ?? controller.sourceReason(),
      run: () => controller.mark(action),
    });
  }
  return commands;
}

export { writeClipboard } from "../../utils/clipboard";
