import { announce } from "../../a11y";
import { NO_RUN_REASON } from "../../commands/reasons";
import { type Command, KEY_MAP } from "../../contracts/command";
import { stageHasViewer, stageOf } from "../../router";
import { useAppStore } from "../../state/store";
import { markDisabledReason, targetAsGridRow } from "../viewer/reviewTarget";
import { propagateCommand } from "./gridTools";
import { useReviewToolsUi } from "./uiStore";
import { useViewPrefs } from "./viewPrefs";

export const TAG_MANAGER_COMMAND = "review.tags.manage";
export const NOTE_PANEL_COMMAND = "viewer.notePanel";
export const MEDIA_BLUR_COMMAND = "view.mediaBlur";

export const NO_NOTE_ROW_REASON = "뷰어에 표시된 행이 없습니다. 그리드에서 행을 선택하세요";
export const NO_MEDIA_VIEW_REASON =
  "미디어가 보이는 탐색·검토 단계(썸네일 보기·뷰어 이미지)에서 쓸 수 있습니다";

/** 미디어 흐리게 needs a page that shows media: a case on 탐색·검토 (thumbnails, viewer image). */
export function mediaBlurReason(): string | undefined {
  const route = useAppStore.getState().route;
  if (!route.runId) return NO_RUN_REASON;
  if (!stageHasViewer(stageOf(route))) return NO_MEDIA_VIEW_REASON;
  return undefined;
}

export function toggleMediaBlur(): void {
  const prefs = useViewPrefs.getState();
  const next = !prefs.mediaBlur;
  prefs.setMediaBlur(next);
  announce(next ? "미디어 흐리게를 켰습니다" : "미디어 흐리게를 껐습니다");
}

export function reviewToolCommands(): Command[] {
  return [
    {
      id: TAG_MANAGER_COMMAND,
      label: "태그 관리…",
      group: "review",
      icon: "tag",
      disabledReason: (ctx) => (ctx.runId ? undefined : NO_RUN_REASON),
      run: (ctx) => {
        if (ctx.runId) useReviewToolsUi.getState().openTagManager(ctx.runId);
      },
    },
    {
      id: NOTE_PANEL_COMMAND,
      label: "메모·이력…",
      group: "review",
      icon: "message",
      disabledReason: (ctx) => {
        if (!ctx.runId) return NO_RUN_REASON;
        const target = useAppStore.getState().viewerTarget;
        if (!target) return NO_NOTE_ROW_REASON;
        return markDisabledReason(target, "relevant");
      },
      run: () => {
        const s = useAppStore.getState();
        const target = s.viewerTarget;
        if (!target) return;
        useReviewToolsUi
          .getState()
          .openNotePanel({ runId: target.runId, row: s.viewerRow ?? targetAsGridRow(target) });
      },
    },
    {
      id: MEDIA_BLUR_COMMAND,
      label: "미디어 흐리게",
      group: "viewer",
      icon: "eye",
      shortcut: KEY_MAP.mediaBlur,
      disabledReason: () => mediaBlurReason(),
      run: toggleMediaBlur,
    },
    // Same-hash propagation: a shell command (not a grid one) so it works in 썸네일 보기 too.
    propagateCommand(),
  ];
}
