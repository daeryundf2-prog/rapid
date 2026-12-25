/**
 * Lazy ARIA tree of the 탐색기 panes (plan r4 §2.2): folders (파일 시스템) and keys (레지스트리).
 *
 * Children load on first expand, a page at a time (`loadChildren(id, after)`); a "더 보기" item
 * loads the next page. Keys (one tab stop, roving): ↑/↓ move, → expands (or moves to the first
 * child), ← collapses (or moves to the parent), Home/End, Enter / click opens the item (the caller
 * navigates). Expanding announces the child count through the shell's one polite live region.
 * Items are flat `treeitem`s with `aria-level` / `aria-setsize` / `aria-posinset` per sibling group.
 */

import { type KeyboardEvent, useEffect, useMemo, useRef, useState } from "react";
import { announce } from "../../a11y";
import { Icon } from "../../icons";
import {
  type ExplorerChildPage,
  type ExplorerTreeItem,
  explorerTreeRows,
  MORE_PREFIX,
  type Row,
} from "./explorerTreeRows";
import { useExplorerBranches } from "./useExplorerBranches";
import "../tree/tree.css";
import "./explorers.css";

export interface ExplorerTreeProps {
  label: string;
  roots: ExplorerTreeItem[];
  loadChildren: (id: string, after: string | null, signal: AbortSignal) => Promise<ExplorerChildPage>;
  selectedId: string | null;
  onOpen: (item: ExplorerTreeItem) => void;
  /** Ids expanded on mount / when they change (ancestors of the selected item). */
  expandIds?: readonly string[];
  /** A new value drops every loaded branch (another run / scope). */
  resetKey: string;
  testId?: string;
}

export function ExplorerTree({
  label,
  roots,
  loadChildren,
  selectedId,
  onOpen,
  expandIds,
  resetKey,
  testId,
}: ExplorerTreeProps) {
  const [focusedId, setFocusedId] = useState<string | null>(null);
  const refs = useRef(new Map<string, HTMLElement>());
  const treeRef = useRef<HTMLUListElement | null>(null);
  const { expanded, setExpanded, branches, notFoundIn, load, pendingMoreFocus } = useExplorerBranches({
    roots,
    loadChildren,
    selectedId,
    expandIds,
    resetKey,
  });

  // "더 보기" finished: move focus to the first child it added (the more row may be gone).
  useEffect(() => {
    const pending = pendingMoreFocus.current;
    if (!pending) return;
    const branch = branches.get(pending.parentId);
    if (!branch || branch.status === "loading") return;
    pendingMoreFocus.current = null;
    const first = branch.items[pending.from];
    // WHY: evidence completeness: Nothing new: the more row (also after a failure, where it asks again) or the parent.
    const target =
      first?.id ??
      (branch.status === "error" || branch.nextAfter
        ? `${MORE_PREFIX}${pending.parentId}`
        : pending.parentId);
    setFocusedId(target);
    refs.current.get(target)?.focus();
  }, [branches, pendingMoreFocus]);

  const rows = useMemo(
    () => explorerTreeRows(roots, branches, expanded, notFoundIn),
    [roots, branches, expanded, notFoundIn],
  );

  // Reveal the selected item once it is rendered (deep link, breadcrumb, reload).
  const scrolledFor = useRef<string | null>(null);
  useEffect(() => {
    if (!selectedId || scrolledFor.current === selectedId) return;
    const element = refs.current.get(selectedId);
    if (!element) return;
    scrolledFor.current = selectedId;
    element.scrollIntoView?.({ block: "center" });
  });

  const focusable = useMemo(() => rows.filter((row) => row.type !== "status"), [rows]);
  const rowId = (row: Row) => (row.type === "item" ? row.item.id : row.id);
  const tabStop =
    (focusedId && focusable.some((row) => rowId(row) === focusedId) && focusedId) ||
    (selectedId && focusable.some((row) => rowId(row) === selectedId) && selectedId) ||
    (focusable[0] ? rowId(focusable[0]) : null);

  const focusRow = (id: string) => {
    setFocusedId(id);
    refs.current.get(id)?.focus();
  };

  const setOpen = (item: ExplorerTreeItem, open: boolean) => {
    setExpanded((prev) => {
      if (prev.has(item.id) === open) return prev;
      const next = new Set(prev);
      if (open) next.add(item.id);
      else next.delete(item.id);
      return next;
    });
    if (open) {
      const branch = branches.get(item.id);
      if (branch?.status === "ready") {
        announce(`${item.label} 펼침, 하위 ${branch.total.toLocaleString("ko-KR")}개`);
      } else announce(`${item.label} 펼침`);
    } else announce(`${item.label} 접음`);
  };

  const activateMore = (row: Extract<Row, { type: "more" }>) => {
    const branch = branches.get(row.parentId);
    if (branch && branch.status !== "loading" && (branch.nextAfter || branch.status === "error")) {
      const active = typeof document !== "undefined" ? document.activeElement : null;
      // Move focus afterwards only when it is on the tree (the more row) or was lost.
      if (!active || active === document.body || treeRef.current?.contains(active)) {
        pendingMoreFocus.current = { parentId: row.parentId, from: branch.items.length };
      }
      load(row.parentId, branch.nextAfter);
      announce("다음 항목을 불러옵니다");
    }
  };

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    const id = (event.target as HTMLElement).closest<HTMLElement>("[data-explorer-id]")?.dataset.explorerId;
    const index = focusable.findIndex((row) => rowId(row) === id);
    if (index < 0) return;
    const row = focusable[index];
    if (!row) return;
    let handled = true;
    switch (event.key) {
      case "ArrowDown": {
        const next = focusable[index + 1];
        if (next) focusRow(rowId(next));
        break;
      }
      case "ArrowUp": {
        const prev = focusable[index - 1];
        if (prev) focusRow(rowId(prev));
        break;
      }
      case "Home":
        if (focusable[0]) focusRow(rowId(focusable[0]));
        break;
      case "End": {
        const last = focusable.at(-1);
        if (last) focusRow(rowId(last));
        break;
      }
      case "ArrowRight":
        if (row.type === "item" && row.item.hasChildren) {
          if (!expanded.has(row.item.id)) setOpen(row.item, true);
          else {
            const child = focusable[index + 1];
            if (child && child.parentId === row.item.id) focusRow(rowId(child));
          }
        }
        break;
      case "ArrowLeft":
        if (row.type === "item" && row.item.hasChildren && expanded.has(row.item.id))
          setOpen(row.item, false);
        else if (row.parentId) focusRow(row.parentId);
        break;
      case "Enter":
      case " ":
        if (row.type === "item") onOpen(row.item);
        else activateMore(row);
        break;
      default:
        handled = false;
    }
    if (handled) {
      event.preventDefault();
      event.stopPropagation();
    }
  };

  return (
    <ul
      ref={treeRef}
      // biome-ignore lint/a11y/noNoninteractiveElementToInteractiveRole: ul is the ARIA tree container
      role="tree"
      aria-label={label}
      className="explorer-tree"
      data-testid={testId}
      onKeyDown={onKeyDown}
    >
      {rows.map((row) => {
        const indent = { paddingInlineStart: `calc(var(--space-2) + ${row.level - 1} * var(--space-4))` };
        if (row.type === "status") {
          return (
            <li
              key={row.id}
              role="none"
              className={`explorer-tree-status${row.error ? " is-error" : ""}`}
              style={indent}
            >
              {row.text}
            </li>
          );
        }
        if (row.type === "more") {
          return (
            // biome-ignore lint/a11y/useKeyWithClickEvents: keyboard handled by the tree root
            <li
              key={row.id}
              role="treeitem"
              data-explorer-id={row.id}
              data-testid={`explorer-more-${row.id}`}
              ref={(el) => {
                if (el) refs.current.set(row.id, el);
                else refs.current.delete(row.id);
              }}
              tabIndex={tabStop === row.id ? 0 : -1}
              aria-level={row.level}
              aria-selected={false}
              aria-busy={row.busy || undefined}
              className={`case-tree-item explorer-tree-more${row.error === undefined ? "" : " is-error"}`}
              style={indent}
              title={row.error}
              onFocus={() => setFocusedId(row.id)}
              onClick={() => activateMore(row)}
            >
              <span className="case-tree-twisty" aria-hidden="true" />
              <span className="case-tree-label">
                {row.busy
                  ? "더 불러오는 중…"
                  : row.error !== undefined
                    ? `다시 시도 · 불러오지 못했습니다: ${row.error}`
                    : `더 보기 (${row.remaining.toLocaleString("ko-KR")}개 남음)`}
              </span>
            </li>
          );
        }
        const { item } = row;
        const isOpen = expanded.has(item.id);
        const isSelected = item.id === selectedId;
        return (
          // biome-ignore lint/a11y/useKeyWithClickEvents: keyboard handled by the tree root
          <li
            key={item.id}
            role="treeitem"
            data-explorer-id={item.id}
            data-testid={`explorer-node-${item.id}`}
            ref={(el) => {
              if (el) refs.current.set(item.id, el);
              else refs.current.delete(item.id);
            }}
            tabIndex={tabStop === item.id ? 0 : -1}
            aria-label={item.description ? `${item.label}, ${item.description}` : item.label}
            aria-level={row.level}
            aria-posinset={row.pos}
            aria-setsize={row.size}
            aria-expanded={item.hasChildren ? isOpen : undefined}
            aria-selected={isSelected}
            aria-current={isSelected ? "location" : undefined}
            title={item.title ?? item.label}
            className={`case-tree-item${isSelected ? " selected" : ""}`}
            style={indent}
            onFocus={() => setFocusedId(item.id)}
            onClick={() => {
              setFocusedId(item.id);
              onOpen(item);
            }}
          >
            {item.hasChildren ? (
              <span
                className="case-tree-twisty"
                aria-hidden="true"
                onClick={(event) => {
                  event.stopPropagation();
                  setOpen(item, !isOpen);
                }}
              >
                <Icon name={isOpen ? "chevron-down" : "chevron-right"} />
              </span>
            ) : (
              <span className="case-tree-twisty" aria-hidden="true" />
            )}
            {item.icon ? <Icon name={item.icon} className="case-tree-icon" /> : null}
            <span className="case-tree-label">{item.label}</span>
            {item.badge ? (
              <span className="badge muted" aria-hidden="true">
                {item.badge}
              </span>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}
