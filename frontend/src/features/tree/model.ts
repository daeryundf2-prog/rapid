import type { ReviewCounts } from "../../api/caseDb";
import type { TreeNode } from "../../api/runs";
import type { CollectionId, ReviewStatus } from "../../contracts/collection";
import { groupByCategory, kindIcon } from "./categories";
import { targetKey } from "./domains";
import { domainNodeCount, NO_DATA_REASON, NO_REGISTRY_TREE_REASON } from "./model/domainCounts";
import { domainNodes } from "./model/domainNodes";
import { evidenceNode } from "./model/evidence";
import { flagsSectionNode } from "./model/flags";
import { questionNodes } from "./model/questions";
import { docsCount, indicatorsLabel } from "./model/serverTree";
import type { DomainRoute, TreeModelInput, TreeModelNode } from "./model/types";

export { analysisEmptyReason, BOOT_ONLY_NATIVE_REASON } from "./model/analysisCounts";
export {
  domainNodeCount,
  emptyNodeReason,
  NO_DERIVED_REASON,
  NO_REGISTRY_TREE_REASON,
} from "./model/domainCounts";
export { domainRoute, domainTotal } from "./model/domainNodes";
export {
  flagsPartialNotice,
  flagsSectionNode,
  flagsUnavailableReason,
  policyAbsences,
  treeFlagsSection,
} from "./model/flags";
export { findTreeNode } from "./model/questions";
export { mergedKindNode } from "./model/serverTree";

export const REVIEW_NODES: Array<{ status: ReviewStatus; label: string }> = [
  { status: "relevant", label: "관련 있음" },
  { status: "needs-review", label: "재검토" },
  { status: "excluded", label: "제외" },
  { status: "include-in-report", label: "보고서 포함" },
];

export function reviewCount(review: ReviewCounts | undefined, status: ReviewStatus): number | undefined {
  if (!review) return undefined;
  if (status === "include-in-report") return review.report_candidates ?? 0;
  return review.by_status?.[status] ?? 0;
}

function dataNode(
  id: CollectionId,
  label: string,
  count: number | undefined,
  emptyReason: string,
  loaded: boolean,
  children?: TreeModelNode[],
): TreeModelNode {
  return {
    id,
    label,
    count,
    route: { collection: id },
    children: children && children.length > 0 ? children : undefined,
    disabledReason: loaded && count === 0 ? emptyReason : undefined,
  };
}

/** 아티팩트 children: category nodes (bold summed count) → kind nodes with icons (X11). */
export function categoryNodes(kinds: TreeNode[]): TreeModelNode[] {
  return groupByCategory(
    kinds,
    (node) => node.kind ?? "",
    (node) => node.count,
  ).map(({ category, total, items }) => ({
    id: `artifacts-category:${category.id}`,
    label: category.label,
    count: total,
    strongCount: true,
    icon: category.icon,
    route: { collection: "artifacts", category: category.id },
    children: items.map<TreeModelNode>((node) => ({
      id: `artifacts:${node.kind}`,
      label: node.label,
      count: node.count,
      icon: kindIcon(node.kind ?? ""),
      route: { collection: "artifacts", kind: node.kind },
    })),
  }));
}

/** 전체 보기 node of an explorer (파일 시스템 · 레지스트리): navigates with its own route target. */
function explorerViewNode(
  id: string,
  label: string,
  target: DomainRoute,
  count: number | string | undefined,
  emptyReason: string,
  loaded: boolean,
): TreeModelNode {
  const empty = loaded && count === 0;
  return {
    id,
    label,
    icon: target.collection === "registry" ? "database" : "hard-drive",
    count,
    route: { collection: target.collection },
    target,
    selectKey: targetKey(target),
    ...(empty ? { disabledReason: emptyReason } : {}),
  };
}

export function buildTreeModel(input: TreeModelInput): TreeModelNode[] {
  const counts = input.summary?.summary?.counts;
  const loaded = Boolean(counts);

  const saved = (input.saved ?? []).map<TreeModelNode>((search, index) => ({
    id: `search:saved:${index}:${search.name}`,
    label: search.name,
    route: { collection: "search" },
    activate: () => input.onOpenSavedSearch?.(search),
  }));

  // U-F7: empty 전체 보기 views are hidden by default too.
  const hideEmpty = (children: TreeModelNode[]) =>
    children.map((child) =>
      child.count === 0 ? { ...child, hiddenReason: child.disabledReason ?? NO_DATA_REASON } : child,
    );

  const viewChildren = hideEmpty([
    dataNode("files", "전체 파일", counts?.files, "이 처리 작업에는 파일 목록이 없습니다", loaded),
    explorerViewNode(
      "fs-explorer",
      "파일 시스템",
      { collection: "files", dir: "" },
      counts?.files,
      "이 처리 작업에는 파일 목록이 없습니다",
      loaded,
    ),
    dataNode(
      "timeline",
      "전체 타임라인",
      counts?.timeline_events,
      "이 처리 작업에는 타임라인 산출물이 없습니다",
      loaded,
    ),
    dataNode("docs", "문서/메일", docsCount(input), "docs-index 산출물이 없는 처리 작업입니다", loaded),
    dataNode(
      "indicators",
      indicatorsLabel(input.tree, "IOC/위험"),
      counts?.indicators,
      "이 처리 작업에는 지표가 없습니다",
      loaded,
    ),
  ]);
  const views: TreeModelNode = {
    id: "views",
    label: "전체 보기",
    icon: "list",
    route: { collection: "files" },
    noSelect: true,
    toggleOnly: true,
    children: viewChildren,
  };
  const advancedChildren = hideEmpty([
    explorerViewNode(
      "registry-explorer",
      "레지스트리 탐색기",
      { collection: "registry" },
      domainNodeCount({ collection: "registry" }, input).count,
      NO_REGISTRY_TREE_REASON,
      Boolean(input.tree),
    ),
    dataNode("artifacts", "전체 아티팩트", counts?.artifacts, "이 처리 작업에는 아티팩트가 없습니다", loaded),
    {
      id: "search",
      label: "검색 결과",
      route: { collection: "search" },
      children: saved.length ? saved : undefined,
    },
  ]);
  const advanced: TreeModelNode = {
    id: "advanced",
    label: "고급",
    icon: "settings",
    route: { collection: "registry" },
    noSelect: true,
    toggleOnly: true,
    note: "전문가용 보기: 레지스트리 키·값 탐색, 수집기가 해석한 기록 행 전체, 검색 결과",
    children: advancedChildren,
  };
  const domains = domainNodes(input);
  const sources: TreeModelNode = {
    id: "sources",
    label: "출처별로 보기",
    icon: "layers",
    route: domains[0]?.route ?? { collection: "artifacts" },
    noSelect: true,
    toggleOnly: true,
    note: "수집 출처(계열)별로 나눈 전체 목록입니다. 질문 노드에 없는 기록도 모두 여기에 있습니다.",
    children: domains,
  };
  return [
    evidenceNode(input.evidence, counts),
    ...questionNodes([...viewChildren, ...domains]),
    flagsSectionNode(input.tree),
    views,
    sources,
    advanced,
  ];
}

export interface FlatNode {
  node: TreeModelNode;
  level: number;
  parentId: string | null;
  posInSet: number;
  setSize: number;
}

/** Visible nodes in DOM order, honoring which parents are expanded. */
export function flattenVisible(nodes: TreeModelNode[], expanded: ReadonlySet<string>): FlatNode[] {
  const out: FlatNode[] = [];
  const walk = (list: TreeModelNode[], level: number, parentId: string | null) => {
    const setSize = list.length;
    for (let i = 0; i < list.length; i += 1) {
      const node = list[i] as TreeModelNode;
      out.push({ node, level, parentId, posInSet: i + 1, setSize });
      if (node.children?.length && expanded.has(node.id)) walk(node.children, level + 1, node.id);
    }
  };
  walk(nodes, 1, null);
  return out;
}

/** U-F7 view of the model: what is shown, and how many empty families are hidden. */
export interface EmptyFilterResult {
  nodes: TreeModelNode[];
  /**
   * Hidden nodes counted at their top-most level (a hidden domain counts once, not with its
   * children): the toggle's "결과 없는 계열 n개".
   */
  hiddenCount: number;
  /** Ids of every node hidden by the rule (shown dimmed while "표시" is on). */
  hiddenIds: ReadonlySet<string>;
}

/**
 * Hide empty families (U-F7): a node with `hiddenReason` is dropped unless `showEmpty` is on or
 * it is in `reveal` (a tree search match, the routed node of a deep link, and their ancestors).
 */
export function filterEmptyNodes(
  nodes: readonly TreeModelNode[],
  showEmpty: boolean,
  reveal: ReadonlySet<string> = new Set(),
): EmptyFilterResult {
  const hiddenIds = new Set<string>();
  let hiddenCount = 0;
  const walk = (list: readonly TreeModelNode[], parentHidden: boolean): TreeModelNode[] => {
    const out: TreeModelNode[] = [];
    for (const node of list) {
      const hidden = Boolean(node.hiddenReason);
      if (hidden) {
        hiddenIds.add(node.id);
        if (!parentHidden) hiddenCount += 1;
      }
      const children = node.children ? walk(node.children, parentHidden || hidden) : undefined;
      if (hidden && !showEmpty && !reveal.has(node.id)) continue;
      out.push(children === undefined ? node : { ...node, children: children.length ? children : undefined });
    }
    return out;
  };
  const shown = walk(nodes, false);
  return { nodes: shown, hiddenCount, hiddenIds };
}
