/**
 * Stage rail (console-ia §3): 접수 · 처리 · 탐색 · 검토 · 보고, Alt+1..5 (Ctrl+1..5 is browser tab switching). Each stage keeps
 * the last route the analyst had in it (per run), so switching stages and back returns to
 * the same view, row and filters. The top bar, viewer, status bar and key map stay global.
 */

import { announce } from "../../a11y";
import { NO_RUN_REASON } from "../../commands/builtin";
import { focusMain } from "../../commands/paneFocus";
import { registerCommands } from "../../commands/registry";
import type { CollectionId } from "../../contracts/collection";
import type { Command } from "../../contracts/command";
import type { IconName } from "../../icons";
import { type Route, STAGES, type Stage, stageOf } from "../../router";
import { treePanelHidden } from "../../state/slices/prefs";
import { useAppStore } from "../../state/store";
import { emit, stageEntered } from "../../telemetry/telemetry";

export interface StageDef {
  id: Stage;
  label: string;
  icon: IconName;
  shortcut: string;
  /** Collection the stage opens on the first visit. */
  home: CollectionId;
  /** Accessible name of the stage's left panel. */
  panelLabel: string;
}

export const STAGE_DEFS: Record<Stage, StageDef> = {
  intake: {
    id: "intake",
    label: "접수",
    icon: "inbox",
    shortcut: "Alt+1",
    home: "intake",
    panelLabel: "탐색 트리",
  },
  process: {
    id: "process",
    label: "처리",
    icon: "cpu",
    shortcut: "Alt+2",
    home: "process",
    panelLabel: "처리 패널",
  },
  explore: {
    id: "explore",
    label: "탐색",
    icon: "search",
    shortcut: "Alt+3",
    home: "files",
    panelLabel: "탐색 트리",
  },
  review: {
    id: "review",
    label: "검토",
    icon: "flag",
    shortcut: "Alt+4",
    home: "review",
    panelLabel: "검토 패널",
  },
  report: {
    id: "report",
    label: "보고",
    icon: "report",
    shortcut: "Alt+5",
    home: "outputs",
    panelLabel: "보고 패널",
  },
};

export const STAGE_HEADING_ID = "stage-heading";

/** Last route per `${runId}|${stage}`. */
const lastRoutes = new Map<string, Route>();

export function rememberRoute(route: Route): void {
  if (!route.runId || !route.collection) return;
  lastRoutes.set(`${route.runId}|${stageOf(route)}`, route);
}

/** The run was imported again: the remembered routes name rows and lists of the earlier result. */
export function forgetStageRoutes(runId: string): void {
  for (const key of lastRoutes.keys()) if (key.startsWith(`${runId}|`)) lastRoutes.delete(key);
}

/** Tests only. */
export function resetStageMemory(): void {
  lastRoutes.clear();
}

/** Route a stage opens: the last one seen in it for this run, else its home view (keeping the viewer row). */
export function stageRoute(stage: Stage, current: Route): Route | null {
  if (!current.runId) return null;
  const remembered = lastRoutes.get(`${current.runId}|${stage}`);
  if (remembered) return remembered;
  const next: Route = { runId: current.runId, collection: STAGE_DEFS[stage].home };
  if (current.row) {
    next.row = current.row;
    if (current.mode) next.mode = current.mode;
  }
  return next;
}

export function openStage(stage: Stage): void {
  const store = useAppStore.getState();
  const next = stageRoute(stage, store.route);
  if (!next) return;
  store.navigate(next);
  // WHY: review_stage_entered's schema (approved-p0.json event:review.stage_entered.scope, H-B2) already allows every stage, so sending all five, not just explore/review, lets F1 see where a case stalls.
  if (next.runId) emit(stageEntered(next.runId, stage));
  // Focus the new stage's panel heading (tabindex=-1 h1) and say the stage name once.
  announce(`단계: ${STAGE_DEFS[stage].label}`, { hold: true });
  // Narrow layout with the panel drawer closed, or the wide panel folded to its strip (F24): the
  // heading is hidden, so the page takes focus.
  const after = useAppStore.getState();
  if ((after.treeIsDrawer && !after.treeDrawerOpen) || treePanelHidden(after)) {
    focusMain();
    return;
  }
  const focusHeading = () => document.getElementById(STAGE_HEADING_ID)?.focus();
  if (typeof window.requestAnimationFrame === "function") window.requestAnimationFrame(focusHeading);
  else focusHeading();
}

export function stageCommands(): Command[] {
  return STAGES.map((stage) => {
    const def = STAGE_DEFS[stage];
    return {
      id: `stage.${stage}`,
      label: `단계: ${def.label}`,
      group: "navigate",
      icon: def.icon,
      shortcut: def.shortcut,
      disabledReason: (ctx) => (ctx.runId ? undefined : NO_RUN_REASON),
      run: () => openStage(stage),
    };
  });
}

let unsubscribe: (() => void) | null = null;

/** Register the five stage commands and start remembering each stage's last route. */
export function registerStageCommands(): () => void {
  const off = registerCommands(stageCommands());
  rememberRoute(useAppStore.getState().route);
  unsubscribe?.();
  unsubscribe = useAppStore.subscribe((state, prev) => {
    if (state.route !== prev.route) rememberRoute(state.route);
  });
  return () => {
    off();
    unsubscribe?.();
    unsubscribe = null;
  };
}
