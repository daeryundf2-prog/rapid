import { type KeyboardEvent, useRef, useState } from "react";
import { announce } from "../../a11y";
import { focusGridWhenReady } from "../../commands/paneFocus";
import { WaitPanel } from "../../components/WaitPanel";
import { Icon } from "../../icons";
import { useAppStore } from "../../state/store";
import { openList } from "../filters/filterStore";
import { ErrorState } from "../views/ViewState";
import { navigate } from "./adapter";
import { LiveRunBanner } from "./LiveRunBanner";
import { GAP_LABEL } from "./model/questions";
import type { TreeModelNode } from "./model/types";
import { TreeItem } from "./TreeItem";
import { useTreePrefs } from "./treePrefs";
import { useTreeState } from "./useTreeModel";
import { useTreeView } from "./useTreeView";
import "../flags/flags.css";
import "./tree.css";

const TYPE_AHEAD_RESET_MS = 600;

export function EvidenceTree({ runId }: { runId: string }) {
  const { model: fullModel, loading, treeSettled, liveTree, noResults, error, refetch } = useTreeState(runId);
  const view = useTreeView(runId, fullModel);
  const { visible, selectedId, hiddenCount, showEmpty, search, setSearch, needle, isNodeOpen, toggle } = view;
  const setShowEmpty = useTreePrefs((s) => s.setShowEmpty);
  const [focusedId, setFocusedId] = useState<string>("question:exec");
  const [blockedReason, setBlockedReason] = useState("");
  const refs = useRef(new Map<string, HTMLLIElement>());
  const typeAhead = useRef({ buffer: "", timer: 0 });
  // The roving tab stop falls back to the first node when the focused one is not shown.
  const tabStopId = visible.some((entry) => entry.node.id === focusedId) ? focusedId : visible[0]?.node.id;

  const focusNode = (id: string) => {
    setFocusedId(id);
    refs.current.get(id)?.focus();
  };

  const activate = (node: TreeModelNode) => {
    if (node.disabledReason) {
      setBlockedReason(node.disabledReason);
      announce(node.disabledReason);
      return;
    }
    setBlockedReason("");
    if (node.toggleOnly) {
      // Domain / group headers only open or close; they never navigate to a child.
      toggle(node.id, !isNodeOpen(node.id));
      return;
    }
    if (node.activate) node.activate();
    else if (node.target) {
      // Domain nodes carry their server filters (`types=` → artifact_type, `ext=`).
      openList({ runId, ...node.target });
      focusGridWhenReady();
    } else navigate({ runId, ...node.route });
  };

  const onKeyDown = (event: KeyboardEvent<HTMLUListElement>) => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    const targetId = (event.target as HTMLElement).closest<HTMLElement>("[role='treeitem']")?.dataset.nodeId;
    const index = visible.findIndex((entry) => entry.node.id === (targetId ?? focusedId));
    const current = visible[index];
    if (!current) return;
    const { node } = current;
    const hasChildren = view.hasShownChildren(node);
    const isOpen = isNodeOpen(node.id);
    const firstVisibleChild = visible[index + 1]?.parentId === node.id ? visible[index + 1] : undefined;
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        if (visible[index + 1]) focusNode(visible[index + 1]?.node.id as string);
        return;
      case "ArrowUp":
        event.preventDefault();
        if (index > 0) focusNode(visible[index - 1]?.node.id as string);
        return;
      case "Home":
        event.preventDefault();
        focusNode(visible[0]?.node.id as string);
        return;
      case "End":
        event.preventDefault();
        focusNode(visible[visible.length - 1]?.node.id as string);
        return;
      case "ArrowRight":
        event.preventDefault();
        if (hasChildren && !isOpen) toggle(node.id, true);
        else if (firstVisibleChild) focusNode(firstVisibleChild.node.id);
        return;
      case "ArrowLeft":
        event.preventDefault();
        if (hasChildren && isOpen) toggle(node.id, false);
        else if (current.parentId && visible.some((entry) => entry.node.id === current.parentId)) {
          focusNode(current.parentId);
        }
        return;
      case "Enter":
      case " ":
        event.preventDefault();
        activate(node);
        return;
      default:
    }
    if (event.key.length === 1 && /\S/.test(event.key)) {
      window.clearTimeout(typeAhead.current.timer);
      typeAhead.current.buffer += event.key.toLocaleLowerCase("ko-KR");
      typeAhead.current.timer = window.setTimeout(() => {
        typeAhead.current.buffer = "";
      }, TYPE_AHEAD_RESET_MS);
      const buffer = typeAhead.current.buffer;
      const ordered = [...visible.slice(index + 1), ...visible.slice(0, index + 1)];
      const hit = ordered.find((entry) => entry.node.label.toLocaleLowerCase("ko-KR").startsWith(buffer));
      if (hit) focusNode(hit.node.id);
    }
  };

  return (
    <div className="case-tree" data-testid="evidence-tree">
      <LiveRunBanner live={liveTree} />
      <input
        type="search"
        className="case-tree-search"
        // The scope in words (console complexity review): this box searches the panel, not the run.
        aria-label="왼쪽 패널에서 찾기"
        placeholder="왼쪽 패널에서 찾기"
        value={search}
        onChange={(event) => setSearch(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === "Escape" && search) {
            event.preventDefault();
            event.stopPropagation();
            setSearch("");
          } else if (event.key === "Enter" || event.key === "ArrowDown") {
            const first = visible.find((entry) =>
              entry.node.label.toLocaleLowerCase("ko-KR").includes(needle),
            );
            if (first) {
              event.preventDefault();
              focusNode(first.node.id);
            }
          }
        }}
      />
      {noResults ? <p className="case-tree-reason">끝까지 처리하지 못해 볼 결과가 없습니다.</p> : null}
      {error && !liveTree ? (
        <div className="case-tree-error" data-testid="tree-error">
          <ErrorState message={`트리를 불러오지 못했습니다: ${error.message}`} onRetry={refetch} />
        </div>
      ) : null}
      {visible.some((entry) => entry.node.marker === GAP_LABEL.partial) ? (
        <p className="case-tree-legend" data-testid="tree-partial-legend">
          <Icon name="partition" />
          <span>{GAP_LABEL.partial}: 이 표시가 있으면 0건이어도 없다고 단정할 수 없습니다.</span>
        </p>
      ) : null}
      {view.searching && visible.length === 0 ? (
        <p className="case-tree-reason">일치하는 노드가 없습니다.</p>
      ) : null}
      {/* biome-ignore lint/a11y/noNoninteractiveElementToInteractiveRole: ul is the ARIA tree container */}
      <ul role="tree" aria-label="케이스 탐색 트리" onKeyDown={onKeyDown}>
        {visible.map((entry) => {
          const { node } = entry;
          const isOpen = isNodeOpen(node.id);
          return (
            <TreeItem
              key={node.id}
              entry={entry}
              itemRef={(el) => {
                if (el) refs.current.set(node.id, el);
                else refs.current.delete(node.id);
              }}
              tabStop={tabStopId === node.id}
              hasChildren={view.hasShownChildren(node)}
              isOpen={isOpen}
              isSelected={node.id === selectedId}
              emptyReason={view.hiddenIds.has(node.id) ? node.hiddenReason : undefined}
              showCount={!loading}
              onFocus={() => setFocusedId(node.id)}
              onActivate={() => activate(node)}
              onToggle={() => toggle(node.id, !isOpen)}
            />
          );
        })}
      </ul>
      {/* Until `/tree`, the summary and the analysis jobs answered (seconds on a large case); it
          floats at the foot of the pane (tree.css), so the nodes do not move. */}
      {treeSettled ? null : <WaitPanel className="floating" label="트리 불러오는 중…" testId="tree-wait" />}
      <p className="case-tree-reason">{blockedReason}</p>
      {/* The count is final once `/tree` answered (before that, kinds look unknown, not empty). */}
      {treeSettled && hiddenCount > 0 ? (
        <button
          type="button"
          className="case-tree-empty-toggle"
          aria-pressed={showEmpty}
          aria-keyshortcuts="T"
          data-testid="tree-empty-toggle"
          title={
            showEmpty
              ? "결과가 없거나 분석되지 않은 계열을 다시 숨깁니다 (T)"
              : "결과가 없거나 분석되지 않은 계열을 흐리게 사유와 함께 표시합니다 (T)"
          }
          onClick={() => {
            const next = !showEmpty;
            setShowEmpty(next);
            announce(
              next
                ? `결과 없는 계열 ${hiddenCount}개를 표시합니다.`
                : `결과 없는 계열 ${hiddenCount}개를 숨겼습니다.`,
            );
          }}
        >
          <Icon name={showEmpty ? "eye" : "list"} />
          <span>
            결과 없는 계열 {hiddenCount.toLocaleString("ko-KR")}개 {showEmpty ? "숨김" : "표시"}
          </span>
        </button>
      ) : null}
    </div>
  );
}
