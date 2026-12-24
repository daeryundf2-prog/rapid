import type { IconName } from "../../icons";

export interface ExplorerTreeItem {
  id: string;
  label: string;
  /** Short count shown as a badge ("1,234"). */
  badge?: string;
  /** Extra words for the accessible name ("파일 1,234개, 12 MB"). */
  description?: string;
  hasChildren: boolean;
  icon?: IconName;
  /** Tooltip. */
  title?: string;
}

export interface ExplorerChildPage {
  items: ExplorerTreeItem[];
  nextAfter: string | null;
  total: number;
}

export interface Branch {
  items: ExplorerTreeItem[];
  nextAfter: string | null;
  total: number;
  status: "loading" | "ready" | "error";
  error?: string;
  /** The load is a next page ("더 보기"): the more row stays (busy) instead of a status line. */
  paging?: boolean;
}

export type Row =
  | {
      type: "item";
      item: ExplorerTreeItem;
      level: number;
      parentId: string | null;
      pos: number;
      size: number;
    }
  | {
      type: "more";
      id: string;
      parentId: string;
      level: number;
      remaining: number;
      busy: boolean;
      failed?: boolean;
    }
  | { type: "status"; id: string; level: number; text: string; error?: boolean; parentId: string };

export const MORE_PREFIX = "more:";
/** Note under a level when a deep-linked item was not found in it. */
const DEEP_LINK_NOT_FOUND = "위치를 찾지 못했습니다";

export function explorerTreeRows(
  roots: ExplorerTreeItem[],
  branches: ReadonlyMap<string, Branch>,
  expanded: ReadonlySet<string>,
  notFoundIn: string | null,
): Row[] {
  const out: Row[] = [];
  const walk = (items: ExplorerTreeItem[], level: number, parentId: string | null) => {
    items.forEach((item, index) => {
      out.push({ type: "item", item, level, parentId, pos: index + 1, size: items.length });
      if (!item.hasChildren || !expanded.has(item.id)) return;
      const branch = branches.get(item.id);
      if (!branch) {
        out.push({
          type: "status",
          id: `status:${item.id}`,
          level: level + 1,
          text: "불러오는 중…",
          parentId: item.id,
        });
        return;
      }
      walk(branch.items, level + 1, item.id);
      if (branch.status === "loading" && branch.paging) {
        // Keep the focused "더 보기" row in place (busy) while the next page loads.
        out.push({
          type: "more",
          id: `${MORE_PREFIX}${item.id}`,
          parentId: item.id,
          level: level + 1,
          remaining: Math.max(0, branch.total - branch.items.length),
          busy: true,
        });
      } else if (branch.status === "loading") {
        out.push({
          type: "status",
          id: `status:${item.id}`,
          level: level + 1,
          text: "불러오는 중…",
          parentId: item.id,
        });
      } else if (branch.status === "error") {
        out.push({
          type: "status",
          id: `status:${item.id}`,
          level: level + 1,
          text: `불러오지 못했습니다: ${branch.error ?? ""}`,
          error: true,
          parentId: item.id,
        });
        out.push({
          type: "more",
          id: `${MORE_PREFIX}${item.id}`,
          parentId: item.id,
          level: level + 1,
          remaining: Math.max(0, branch.total - branch.items.length),
          busy: false,
          failed: true,
        });
      } else if (branch.nextAfter) {
        out.push({
          type: "more",
          id: `${MORE_PREFIX}${item.id}`,
          parentId: item.id,
          level: level + 1,
          remaining: Math.max(0, branch.total - branch.items.length),
          busy: false,
        });
      } else if (branch.items.length === 0) {
        out.push({
          type: "status",
          id: `status:${item.id}`,
          level: level + 1,
          text: "하위 항목이 없습니다",
          parentId: item.id,
        });
      }
      if (notFoundIn === item.id && branch.status === "ready") {
        out.push({
          type: "status",
          id: `notfound:${item.id}`,
          level: level + 1,
          text: branch.nextAfter
            ? `${DEEP_LINK_NOT_FOUND} · 더 보기로 계속 찾을 수 있습니다`
            : DEEP_LINK_NOT_FOUND,
          error: true,
          parentId: item.id,
        });
      }
    });
  };
  walk(roots, 1, null);
  return out;
}
