import { getCommand, runCommand } from "../../commands/registry";
import type { MenuItem } from "../../components/MenuButton";
import type { GridRow } from "../../contracts/collection";
import type { CommandContext } from "../../contracts/command";
import type { Route } from "../../router";
import { NOTE_PANEL_COMMAND, TAG_MANAGER_COMMAND } from "../review/commands";
import {
  defaultPropagationTags,
  isSystemTagName,
  PROPAGATE_COMMAND,
  propagateReason,
  runPropagation,
} from "../review/gridTools";
import { type PivotId, recordPivots } from "./pivots";

/** Menu icons of the pivots. */
const PIVOT_ICONS: Record<PivotId, MenuItem["icon"]> = {
  "same-user": "filter",
  "same-logon": "filter",
  "same-hash": "filter",
  "same-target": "filter",
  "same-key": "filter",
  "same-source": "filter",
  "timeline-window": "clock",
  "matched-event": "external",
  "source-artifact": "external",
};

/** A shell command that is not registered in this window (the pop-out viewer). */
const POPOUT_ONLY_REASON = "이 창에서는 쓸 수 없습니다. 메인 창의 뷰어에서 실행하세요";

/**
 * "같은 해시 행에 전파" section of the viewer menu, always on the viewer row: the default entry
 * spreads every user tag of the row; then one entry per tag on the row (system tags 북마크 ·
 * 우선순위 n only this way) so the examiner chooses what spreads.
 */
export function propagationItems(row: GridRow | null, runId: string | null): MenuItem[] {
  const rows = row ? [row] : [];
  const user = defaultPropagationTags(rows);
  const all: MenuItem = {
    id: PROPAGATE_COMMAND,
    label: user.length
      ? `같은 해시 행에 태그 전파: 사용자 태그 전부 (${user.join(", ")})`
      : "같은 해시 행에 태그 전파",
    command: PROPAGATE_COMMAND,
    icon: "tag",
    section: "같은 해시 행에 전파",
    disabledReason: propagateReason(runId, rows),
    onSelect: () => void runPropagation(runId, rows),
  };
  const each = (row?.tags ?? []).map(
    (name): MenuItem => ({
      id: `${PROPAGATE_COMMAND}.${name}`,
      label: `'${name}'만 전파${isSystemTagName(name) ? " (시스템 태그)" : ""}`,
      command: `${PROPAGATE_COMMAND}.one`,
      icon: "tag",
      disabledReason: propagateReason(runId, rows, [name]),
      onSelect: () => void runPropagation(runId, rows, [name]),
    }),
  );
  return [all, ...each];
}

// Review tools (AXIOM E3): note history with author/time, tag manager — behind 고급….
export function reviewToolItems(ctx: CommandContext): MenuItem[] {
  return [NOTE_PANEL_COMMAND, TAG_MANAGER_COMMAND].map((id, index): MenuItem => {
    const command = getCommand(id);
    return {
      id,
      label: command?.label ?? id,
      command: id,
      icon: id === NOTE_PANEL_COMMAND ? "clock" : "tag",
      section: index === 0 ? "리뷰 도구" : undefined,
      disabledReason: command ? command.disabledReason?.(ctx) : POPOUT_ONLY_REASON,
      onSelect: () => void runCommand(id),
    };
  });
}

// Pivots (viewer redesign §5): the same list as the grid row menu, each with its reason. The
// same nine also exist as grid.pivot.* commands (palette, keys) — 피벗… only groups them.
export function pivotItems(
  row: GridRow | null,
  runId: string,
  tz: string | undefined,
  navigate: (route: Route) => void,
): MenuItem[] {
  return recordPivots(row, runId, tz).map((pivot) => ({
    id: `viewer.pivot.${pivot.id}`,
    label: pivot.value
      ? `${pivot.label}: ${pivot.value.length > 40 ? `${pivot.value.slice(0, 39)}…` : pivot.value}`
      : pivot.label,
    command: `viewer.pivot.${pivot.id}`,
    icon: PIVOT_ICONS[pivot.id],
    disabledReason: pivot.reason,
    onSelect: () => {
      if (pivot.route) navigate(pivot.route);
    },
  }));
}
