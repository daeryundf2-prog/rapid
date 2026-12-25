import type { Ref } from "react";
import { Icon } from "../../icons";
import type { FlatNode } from "./model";
import { UNKNOWN_COUNT } from "./model/analysisCounts";
import { CHECKED_EMPTY_LABEL } from "./model/domainNodes";
import { flagCountsText } from "./model/flags";
import { GAP_LABEL } from "./model/questions";
import type { TreeModelNode } from "./model/types";

const DAMAGED_ONLY = "손상된 기록만 있음";

function treeItemLabel(node: TreeModelNode): string {
  const marker = node.count === 0 && node.remark ? DAMAGED_ONLY : node.marker;
  const label = marker ? `${node.label} (${marker})` : node.label;
  const flags = node.flagCounts ? `, ${flagCountsText(node.flagCounts)}` : "";
  if (node.checkedEmpty) return `${label}, ${CHECKED_EMPTY_LABEL}${flags}`;
  if (node.count === undefined) return `${label}${flags}`;
  if (node.count === UNKNOWN_COUNT) return `${label}, 건수 미상${flags}`;
  return typeof node.count === "number"
    ? `${label}, ${node.count.toLocaleString("ko-KR")}건${flags}`
    : `${label}, 진행 ${node.count}${flags}`;
}

/** Strongest grade with rows (the badge colour) and its count. */
function topFlag(counts: TreeModelNode["flagCounts"]): { grade: "A" | "B" | "C"; count: number } | null {
  for (const grade of ["A", "B", "C"] as const) {
    const count = counts?.[grade] ?? 0;
    if (count > 0) return { grade, count };
  }
  return null;
}

export function TreeItem({
  entry,
  itemRef,
  tabStop,
  hasChildren,
  isOpen,
  isSelected,
  emptyReason,
  showCount,
  onFocus,
  onActivate,
  onToggle,
}: {
  entry: FlatNode;
  itemRef: Ref<HTMLLIElement>;
  tabStop: boolean;
  hasChildren: boolean;
  isOpen: boolean;
  isSelected: boolean;
  emptyReason: string | undefined;
  showCount: boolean;
  onFocus: () => void;
  onActivate: () => void;
  onToggle: () => void;
}) {
  const { node, level, posInSet, setSize } = entry;
  // 특이사항 badge (U-F4): strongest grade and its rows; the full split is in the name.
  const top = topFlag(node.flagCounts);
  const partial = node.marker === GAP_LABEL.partial;
  return (
    // biome-ignore lint/a11y/useKeyWithClickEvents: keyboard handled by the tree root (arrows/Enter/Space)
    <li
      role="treeitem"
      data-node-id={node.id}
      data-testid={`tree-node-${node.id}`}
      ref={itemRef}
      tabIndex={tabStop ? 0 : -1}
      aria-label={treeItemLabel(node)}
      aria-level={level}
      aria-posinset={posInSet}
      aria-setsize={setSize}
      aria-expanded={hasChildren ? isOpen : undefined}
      aria-selected={isSelected}
      aria-current={isSelected ? "page" : undefined}
      aria-disabled={node.disabledReason ? true : undefined}
      // The 특이사항 section's note (partial coverage) is read, not only hovered.
      aria-description={
        emptyReason ? `결과 없음: ${emptyReason}` : node.id === "flags" ? node.note : undefined
      }
      data-hidden-empty={emptyReason ? "" : undefined}
      data-checked-empty={node.checkedEmpty ? "" : undefined}
      title={
        node.disabledReason ??
        (emptyReason
          ? `결과 없음: ${emptyReason}`
          : (node.note ?? (node.checkedEmpty ? CHECKED_EMPTY_LABEL : node.label)))
      }
      className={`case-tree-item${isSelected ? " selected" : ""}${node.disabledReason ? " disabled" : ""}${node.count === 0 ? " is-empty" : ""}${node.checkedEmpty ? " is-checked-empty" : ""}${node.dimmed || emptyReason ? " is-dimmed" : ""}`}
      style={{ paddingInlineStart: `calc(var(--space-2) + ${level - 1} * var(--space-4))` }}
      onFocus={onFocus}
      onClick={(event) => {
        event.stopPropagation();
        onActivate();
      }}
    >
      {hasChildren ? (
        <span
          className="case-tree-twisty"
          aria-hidden="true"
          onClick={(event) => {
            event.stopPropagation();
            onToggle();
          }}
        >
          <Icon name={isOpen ? "chevron-down" : "chevron-right"} />
        </span>
      ) : (
        <span className="case-tree-twisty" aria-hidden="true" />
      )}
      {node.icon ? (
        <Icon name={node.icon} className="case-tree-icon" />
      ) : (
        <span className="case-tree-icon" aria-hidden="true" />
      )}
      <span className="case-tree-label">
        {node.label}
        {node.count === 0 && node.remark ? (
          <span className="case-tree-remark" aria-hidden="true">
            {" "}
            {DAMAGED_ONLY}
          </span>
        ) : null}
      </span>
      {partial ? (
        <Icon name="partition" className="case-tree-partial" />
      ) : node.marker ? (
        <span className="case-tree-marker" aria-hidden="true">
          {node.marker}
        </span>
      ) : null}
      {top && node.flagCounts ? (
        <span
          className="case-tree-flag-dot"
          data-grade={top.grade}
          title={flagCountsText(node.flagCounts)}
          aria-hidden="true"
        />
      ) : null}
      {/* Counts stay hidden until the first load settles (review #11): no "—" flicker. */}
      {node.checkedEmpty && showCount ? (
        <span className="badge muted is-checked-empty" aria-hidden="true">
          {CHECKED_EMPTY_LABEL}
        </span>
      ) : (
        node.count !== undefined &&
        !(node.count === 0 && node.marker && !partial) &&
        showCount && (
          <span
            className={`badge muted${node.strongCount && node.count !== 0 ? " strong" : ""}`}
            aria-hidden="true"
          >
            {typeof node.count === "number" ? node.count.toLocaleString("ko-KR") : node.count}
          </span>
        )
      )}
    </li>
  );
}
