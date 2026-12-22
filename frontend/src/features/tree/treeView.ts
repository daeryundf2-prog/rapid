import { targetKey } from "./domains";
import { type FlatNode, flattenVisible } from "./model";
import type { TreeModelNode } from "./model/types";

/** What a tree search shows: the matches with their ancestors, and which of those hold a match below. */
export interface TreeSearchView {
  keep: ReadonlySet<string>;
  open: ReadonlySet<string>;
}

/** Match `needle` (lower-cased) against ALL nodes, collapsed domains included; null without a search. */
export function searchTree(model: readonly TreeModelNode[], needle: string): TreeSearchView | null {
  if (!needle) return null;
  const keep = new Set<string>();
  const open = new Set<string>();
  const walk = (nodes: readonly TreeModelNode[], ancestors: string[]): boolean => {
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
  walk(model, []);
  return { keep, open };
}

/** Ids of the node and its ancestors, or null when it is not in the tree. */
export function pathTo(nodes: readonly TreeModelNode[], id: string, trail: string[] = []): string[] | null {
  for (const node of nodes) {
    if (node.id === id) return [...trail, node.id];
    const hit = node.children ? pathTo(node.children, id, [...trail, node.id]) : null;
    if (hit) return hit;
  }
  return null;
}

/**
 * One selected node: the first (DFS order) whose key is the route's — the 전체 보기 views come
 * before the domain nodes that repeat them (전체 파일, IOC). Hidden (empty) nodes count too: a
 * deep link to one reveals it.
 */
export function selectedNode(nodes: readonly TreeModelNode[], routeKey: string): TreeModelNode | null {
  for (const node of nodes) {
    if (!node.noSelect && !node.activate && (node.selectKey ?? targetKey({ ...node.route })) === routeKey) {
      return node;
    }
    const hit = node.children ? selectedNode(node.children, routeKey) : null;
    if (hit) return hit;
  }
  return null;
}

/** Rows on screen: the expanded tree, or during a search only the kept nodes (renumbered per parent). */
export function visibleNodes(
  model: TreeModelNode[],
  expanded: ReadonlySet<string>,
  searchView: TreeSearchView | null,
  searchClosed: ReadonlySet<string> | null,
): FlatNode[] {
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
}
