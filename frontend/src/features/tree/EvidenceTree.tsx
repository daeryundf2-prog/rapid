import { type KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { announce } from "../../a11y";
import { focusGridWhenReady } from "../../commands/builtin";
import { WaitPanel } from "../../components/WaitPanel";
import { Icon } from "../../icons";
import { useAppStore } from "../../state/store";
import { navigate } from "./adapter";
import { targetKey } from "./domains";
import { LiveRunBanner } from "./LiveRunBanner";
import {
  CHECKED_EMPTY_LABEL,
  filterEmptyNodes,
  flagCountsText,
  flattenVisible,
  type TreeModelNode,
  UNKNOWN_COUNT,
} from "./model";
import { useTreePrefs } from "./treePrefs";
import { useTreeState } from "./useTreeModel";
import "../flags/flags.css";
import "./tree.css";

const DEFAULT_EXPANDED = ["evidence", "search"];
const TYPE_AHEAD_RESET_MS = 600;

function treeItemLabel(node: TreeModelNode): string {
  const label = node.marker ? `${node.label} (${node.marker})` : node.label;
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

/** Ids of the node and its ancestors, or null when it is not in the tree. */
function pathTo(nodes: readonly TreeModelNode[], id: string, trail: string[] = []): string[] | null {
  for (const node of nodes) {
    if (node.id === id) return [...trail, node.id];
    const hit = node.children ? pathTo(node.children, id, [...trail, node.id]) : null;
    if (hit) return hit;
  }
  return null;
}

export function EvidenceTree({ runId }: { runId: string }) {
  const { model: fullModel, loading, treeSettled, liveTree, error, refetch } = useTreeState(runId);
  // U-F7: empty families are hidden unless "결과 없는 계열 표시" (T) is on; the T command needs a
  // mounted tree.
  const showEmpty = useTreePrefs((s) => s.showEmpty);
  const setShowEmpty = useTreePrefs((s) => s.setShowEmpty);
  useEffect(() => {
    useTreePrefs.setState((s) => ({ mounted: s.mounted + 1 }));
    return () => useTreePrefs.setState((s) => ({ mounted: Math.max(0, s.mounted - 1) }));
  }, []);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set(DEFAULT_EXPANDED));
  const [focusedId, setFocusedId] = useState<string>("question:exec");
  const [blockedReason, setBlockedReason] = useState("");
  const refs = useRef(new Map<string, HTMLLIElement>());
  const typeAhead = useRef({ buffer: "", timer: 0 });

  // Tree search (트리 검색): matches ALL nodes, collapsed domains included; the matches and their
  // ancestors are shown expanded. Type-ahead keeps working on the visible nodes.
  const [search, setSearch] = useState("");
  const needle = search.trim().toLocaleLowerCase("ko-KR");
  const searchView = useMemo(() => {
    if (!needle) return null;
    const keep = new Set<string>();
    const open = new Set<string>();
    const walk = (nodes: TreeModelNode[], ancestors: string[]): boolean => {
      let any = false;
      for (const node of nodes) {
        const self = node.label.toLocaleLowerCase("ko-KR").includes(needle);
        const below = node.children ? walk(node.children, [...ancestors, node.id]) : false;
        if (self || below) {
          keep.add(node.id);
          for (const id of ancestors) keep.add(id);
          if (below) open.add(node.id);
          any = true;
        }
      }
      return any;
    };
    walk(fullModel, []);
    return { keep, open };
  }, [fullModel, needle]);
  const routeKey = useAppStore((s) =>
    s.route.runId === runId && s.route.collection
      ? targetKey({ ...s.route, collection: s.route.collection })
      : "",
  );
  // One selected node: the first (DFS order) whose key is the route's — the 전체 보기 views come
  // before the domain nodes that repeat them (전체 파일, IOC). Hidden (empty) nodes count too: a
  // deep link to one reveals it.
  const selectedId = useMemo(() => {
    const visit = (nodes: TreeModelNode[]): string | null => {
      for (const node of nodes) {
        if (
          !node.noSelect &&
          !node.activate &&
          (node.selectKey ?? targetKey({ ...node.route })) === routeKey
        ) {
          return node.id;
        }
        const hit = node.children ? visit(node.children) : null;
        if (hit) return hit;
      }
      return null;
    };
    return routeKey ? visit(fullModel) : null;
  }, [fullModel, routeKey]);
  const reveal = useMemo(() => {
    const ids = new Set<string>(searchView?.keep ?? []);
    for (const id of selectedId ? (pathTo(fullModel, selectedId) ?? []) : []) ids.add(id);
    return ids;
  }, [fullModel, searchView, selectedId]);
  // The folded panel strip (F24) names the selected node: "전체 타임라인", "검색 결과" …
  const selectedLabel = useMemo(() => {
    const find = (nodes: readonly TreeModelNode[]): string => {
      for (const node of nodes) {
        if (node.id === selectedId) return node.label;
        const hit = node.children ? find(node.children) : "";
        if (hit) return hit;
      }
      return "";
    };
    return selectedId ? find(fullModel) : "";
  }, [fullModel, selectedId]);
  useEffect(() => {
    useTreePrefs.setState({ location: selectedLabel });
  }, [selectedLabel]);
  useEffect(() => () => useTreePrefs.setState({ location: "" }), []);
  const emptyView = useMemo(
    () => filterEmptyNodes(fullModel, showEmpty, reveal),
    [fullModel, showEmpty, reveal],
  );
  const model = emptyView.nodes;
  const [searchToggled, setSearchToggled] = useState<{ needle: string; closed: Set<string> }>({
    needle: "",
    closed: new Set(),
  });
  const searchClosed = searchToggled.needle === needle ? searchToggled.closed : null;
  const isNodeOpen = useCallback(
    (id: string) =>
      searchView ? (expanded.has(id) || searchView.open.has(id)) && !searchClosed?.has(id) : expanded.has(id),
    [expanded, searchView, searchClosed],
  );
  const visible = useMemo(() => {
    if (!searchView) return flattenVisible(model, expanded);
    const shown = new Set([...expanded, ...searchView.open]);
    if (searchClosed) for (const id of searchClosed) shown.delete(id);
    const filtered = flattenVisible(model, shown).filter((entry) => searchView.keep.has(entry.node.id));
    const counts = new Map<string | null, number>();
    for (const entry of filtered) counts.set(entry.parentId, (counts.get(entry.parentId) ?? 0) + 1);
    const seen = new Map<string | null, number>();
    return filtered.map((entry) => {
      const posInSet = (seen.get(entry.parentId) ?? 0) + 1;
      seen.set(entry.parentId, posInSet);
      return { ...entry, posInSet, setSize: counts.get(entry.parentId) ?? 1 };
    });
  }, [model, expanded, searchView, searchClosed]);
  // The roving tab stop falls back to the first node when the focused one is not shown.
  const tabStopId = visible.some((entry) => entry.node.id === focusedId) ? focusedId : visible[0]?.node.id;

  const focusNode = useCallback((id: string) => {
    setFocusedId(id);
    refs.current.get(id)?.focus();
  }, []);

  const toggle = useCallback(
    (id: string, open: boolean) => {
      if (searchView) {
        setSearchToggled((prev) => {
          const next = new Set(prev.needle === needle ? prev.closed : undefined);
          if (open) next.delete(id);
          else next.add(id);
          return { needle, closed: next };
        });
        if (open && !searchView.open.has(id)) {
          setExpanded((prev) => (prev.has(id) ? prev : new Set([...prev, id])));
        }
        return;
      }
      setExpanded((prev) => {
        const next = new Set(prev);
        if (open) next.add(id);
        else next.delete(id);
        return next;
      });
    },
    [searchView, needle],
  );

  const activate = useCallback(
    (node: TreeModelNode) => {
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
        useAppStore.getState().navigate({ runId, ...node.target });
        focusGridWhenReady();
      } else navigate({ runId, ...node.route });
    },
    [runId, toggle, isNodeOpen],
  );

  const onKeyDown = (event: KeyboardEvent<HTMLUListElement>) => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    const targetId = (event.target as HTMLElement).closest<HTMLElement>("[role='treeitem']")?.dataset.nodeId;
    const index = visible.findIndex((entry) => entry.node.id === (targetId ?? focusedId));
    const current = visible[index];
    if (!current) return;
    const { node } = current;
    const hasChildren = searchView
      ? Boolean(node.children?.some((child) => searchView.keep.has(child.id)))
      : Boolean(node.children?.length);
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

  const selected = (node: TreeModelNode) => node.id === selectedId;

  // Open the domain (and group, e.g. 실행 흔적 › Amcache) that holds the selected node (deep links, 결과 보기 →).
  useEffect(() => {
    if (!selectedId) return;
    const ancestors = (nodes: TreeModelNode[], trail: string[]): string[] | null => {
      for (const node of nodes) {
        if (node.id === selectedId) return trail;
        const hit = node.children ? ancestors(node.children, [...trail, node.id]) : null;
        if (hit) return hit;
      }
      return null;
    };
    const open = ancestors(model, []) ?? [];
    if (!open.length) return;
    setExpanded((prev) => (open.every((id) => prev.has(id)) ? prev : new Set([...prev, ...open])));
  }, [model, selectedId]);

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
      {error ? (
        <div className="case-tree-error" role="alert" data-testid="tree-error">
          <p>트리를 불러오지 못했습니다: {error.message}</p>
          <button type="button" className="button ghost" onClick={refetch}>
            다시 시도
          </button>
        </div>
      ) : null}
      {searchView && visible.length === 0 ? (
        <p className="case-tree-reason">일치하는 노드가 없습니다.</p>
      ) : null}
      {/* biome-ignore lint/a11y/noNoninteractiveElementToInteractiveRole: ul is the ARIA tree container */}
      <ul role="tree" aria-label="케이스 탐색 트리" onKeyDown={onKeyDown}>
        {visible.map(({ node, level, posInSet, setSize }) => {
          const hasChildren = searchView
            ? Boolean(node.children?.some((child) => searchView.keep.has(child.id)))
            : Boolean(node.children?.length);
          const isOpen = isNodeOpen(node.id);
          const isSelected = selected(node);
          const emptyReason = emptyView.hiddenIds.has(node.id) ? node.hiddenReason : undefined;
          return (
            // biome-ignore lint/a11y/useKeyWithClickEvents: keyboard handled by the tree root (arrows/Enter/Space)
            <li
              key={node.id}
              role="treeitem"
              data-node-id={node.id}
              data-testid={`tree-node-${node.id}`}
              ref={(el) => {
                if (el) refs.current.set(node.id, el);
                else refs.current.delete(node.id);
              }}
              tabIndex={tabStopId === node.id ? 0 : -1}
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
                  : (node.note ?? (node.checkedEmpty ? CHECKED_EMPTY_LABEL : undefined)))
              }
              className={`case-tree-item${isSelected ? " selected" : ""}${node.disabledReason ? " disabled" : ""}${node.count === 0 ? " is-empty" : ""}${node.checkedEmpty ? " is-checked-empty" : ""}${node.dimmed || emptyReason ? " is-dimmed" : ""}`}
              style={{ paddingInlineStart: `calc(var(--space-2) + ${level - 1} * var(--space-4))` }}
              onFocus={() => setFocusedId(node.id)}
              onClick={(event) => {
                event.stopPropagation();
                activate(node);
              }}
            >
              {hasChildren ? (
                <span
                  className="case-tree-twisty"
                  aria-hidden="true"
                  onClick={(event) => {
                    event.stopPropagation();
                    toggle(node.id, !isOpen);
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
              <span className="case-tree-label">{node.label}</span>
              {node.marker ? (
                <span className="case-tree-marker" aria-hidden="true">
                  {node.marker}
                </span>
              ) : null}
              {(() => {
                // 특이사항 badge (U-F4): strongest grade and its rows; the full split is in the name.
                const top = topFlag(node.flagCounts);
                return top && node.flagCounts ? (
                  <span
                    className="case-tree-flag flag-chip"
                    data-grade={top.grade}
                    title={flagCountsText(node.flagCounts)}
                    aria-hidden="true"
                  >
                    <span className="flag-chip-grade">{top.grade}</span>
                    {top.count.toLocaleString("ko-KR")}
                  </span>
                ) : null;
              })()}
              {/* Counts stay hidden until the first load settles (review #11): no "—" flicker. */}
              {node.checkedEmpty && !loading ? (
                <span className="badge muted is-checked-empty" aria-hidden="true">
                  {CHECKED_EMPTY_LABEL}
                </span>
              ) : (
                node.count !== undefined &&
                !loading && (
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
        })}
      </ul>
      {/* Until `/tree`, the summary and the analysis jobs answered (seconds on a large case); it
          floats at the foot of the pane (tree.css), so the nodes do not move. */}
      {treeSettled ? null : <WaitPanel className="floating" label="트리 불러오는 중…" testId="tree-wait" />}
      <p className="case-tree-reason">{blockedReason}</p>
      {/* The count is final once `/tree` answered (before that, kinds look unknown, not empty). */}
      {treeSettled && emptyView.hiddenCount > 0 ? (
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
                ? `결과 없는 계열 ${emptyView.hiddenCount}개를 표시합니다.`
                : `결과 없는 계열 ${emptyView.hiddenCount}개를 숨겼습니다.`,
            );
          }}
        >
          <Icon name={showEmpty ? "eye" : "list"} />
          <span>
            결과 없는 계열 {emptyView.hiddenCount.toLocaleString("ko-KR")}개 {showEmpty ? "숨김" : "표시"}
          </span>
        </button>
      ) : null}
    </div>
  );
}
