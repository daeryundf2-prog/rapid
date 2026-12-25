import { useCallback, useEffect, useMemo, useState } from "react";
import { useAppStore } from "../../state/store";
import { targetKey } from "./domains";
import { filterEmptyNodes } from "./model";
import type { TreeModelNode } from "./model/types";
import { useTreePrefs } from "./treePrefs";
import { pathTo, searchTree, selectedNode, visibleNodes } from "./treeView";

const DEFAULT_EXPANDED = ["evidence", "search"];

export function useTreeView(runId: string, fullModel: TreeModelNode[]) {
  // U-F7: empty families are hidden unless "결과 없는 계열 표시" (T) is on; the T command needs a
  // mounted tree.
  const showEmpty = useTreePrefs((s) => s.showEmpty);
  useEffect(() => {
    useTreePrefs.setState((s) => ({ mounted: s.mounted + 1 }));
    return () => useTreePrefs.setState((s) => ({ mounted: Math.max(0, s.mounted - 1) }));
  }, []);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set(DEFAULT_EXPANDED));

  // Tree search (트리 검색): matches ALL nodes, collapsed domains included; the matches and their
  // ancestors are shown expanded. Type-ahead keeps working on the visible nodes.
  const [search, setSearch] = useState("");
  const needle = search.trim().toLocaleLowerCase("ko-KR");
  const searchView = useMemo(() => searchTree(fullModel, needle), [fullModel, needle]);
  const routeKey = useAppStore((s) =>
    s.route.runId === runId && s.route.collection
      ? targetKey({ ...s.route, collection: s.route.collection })
      : "",
  );
  const selected = useMemo(
    () => (routeKey ? selectedNode(fullModel, routeKey) : null),
    [fullModel, routeKey],
  );
  const selectedId = selected?.id ?? null;
  const reveal = useMemo(() => {
    const ids = new Set<string>(searchView?.keep ?? []);
    for (const id of selectedId ? (pathTo(fullModel, selectedId) ?? []) : []) ids.add(id);
    return ids;
  }, [fullModel, searchView, selectedId]);
  // The folded panel strip (F24) names the selected node: "전체 타임라인", "검색 결과" …
  const selectedLabel = selected?.label ?? "";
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
  const hasShownChildren = (node: TreeModelNode) =>
    searchView
      ? Boolean(node.children?.some((child) => searchView.keep.has(child.id)))
      : Boolean(node.children?.length);
  const visible = useMemo(
    () => visibleNodes(model, expanded, searchView, searchClosed),
    [model, expanded, searchView, searchClosed],
  );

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

  // Open the domain (and group, e.g. 실행 흔적 › Amcache) that holds the selected node (deep links, 결과 보기 →).
  // WHY: evidence tree: Once per selection: a live run rebuilds the model every few seconds, and that must not reopen a domain the analyst closed.
  const selectedPath = useMemo(
    () => (selectedId ? JSON.stringify(pathTo(model, selectedId)?.slice(0, -1) ?? []) : "[]"),
    [model, selectedId],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: another node under the same parent reopens it
  useEffect(() => {
    const open = JSON.parse(selectedPath) as string[];
    if (!open.length) return;
    setExpanded((prev) => (open.every((id) => prev.has(id)) ? prev : new Set([...prev, ...open])));
  }, [selectedPath, selectedId]);

  return {
    showEmpty,
    search,
    setSearch,
    needle,
    searching: searchView !== null,
    selectedId,
    hiddenCount: emptyView.hiddenCount,
    hiddenIds: emptyView.hiddenIds,
    visible,
    isNodeOpen,
    hasShownChildren,
    toggle,
  };
}
