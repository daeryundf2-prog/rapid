/** Reads of the run's server tree (`GET /api/runs/{id}/tree`): kind nodes merged across domains, node lookup, labels. */

import type { RunTree, TreeNode } from "../../../api/runs";
import { GRADES, type Grade } from "../../flags/catalog";
import type { TreeModelInput } from "./types";

/** Every kind-level server node (`artifacts:<kind>` and routed `artifacts:<kind>@<domain>`). */
function allKindNodes(tree: RunTree | undefined): TreeNode[] {
  const found: TreeNode[] = [];
  const visit = (node: TreeNode) => {
    if (node.collection === "artifacts" && node.kind && !node.artifact_type) found.push(node);
    for (const child of node.children ?? []) visit(child);
  };
  for (const node of tree?.nodes ?? []) visit(node);
  return found;
}

/**
 * One merged node per kind: a kind whose types the server routes to several domains appears as
 * `artifacts:<kind>` plus `artifacts:<kind>@<domain>`; the merged count is their sum (each node
 * counts only the types placed in its domain once the kind is split).
 */
export function mergedKindNode(tree: RunTree | undefined, kind: string): TreeNode | undefined {
  return mergeKindNodes(allKindNodes(tree).filter((node) => node.kind === kind));
}

function mergeKindNodes(nodes: TreeNode[]): TreeNode | undefined {
  const [first] = nodes;
  if (!first) return undefined;
  const truePrimary = nodes.find((node) => node.id === `artifacts:${node.kind}`);
  const primary = truePrimary ?? first;
  if (nodes.length === 1) return primary;
  // The primary node's artifact_type_counts are the whole kind's; without one, sum the domains.
  let perType = truePrimary?.artifact_type_counts;
  if (!perType) {
    const sum: Record<string, number> = {};
    let typed = false;
    for (const node of nodes) {
      const counts = node.domain_artifact_type_counts ?? node.artifact_type_counts;
      if (!counts) continue;
      typed = true;
      for (const [type, count] of Object.entries(counts)) {
        if (typeof count === "number") sum[type] = (sum[type] ?? 0) + count;
      }
    }
    perType = typed ? sum : undefined;
  }
  const flags = sumFlagCounts(nodes.map((node) => node.flag_counts));
  return {
    ...primary,
    id: `artifacts:${primary.kind}`,
    count: nodes.reduce((sum, node) => sum + (node.count ?? 0), 0),
    ...(flags ? { flag_counts: flags } : {}),
    ...(perType ? { artifact_type_counts: perType } : {}),
    children: nodes.flatMap((node) => node.children ?? []),
  };
}

/** Kind-level artifact nodes (skipping the grouping level), one per kind, largest first. */
export function artifactKindNodes(tree: RunTree | undefined): TreeNode[] {
  const byKind = new Map<string, TreeNode[]>();
  for (const node of allKindNodes(tree)) {
    const list = byKind.get(node.kind as string) ?? [];
    list.push(node);
    byKind.set(node.kind as string, list);
  }
  return [...byKind.values()]
    .map((nodes) => mergeKindNodes(nodes) as TreeNode)
    .filter((node) => node.count > 0)
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}

export function findServerNode(tree: RunTree | undefined, id: string): TreeNode | undefined {
  let found: TreeNode | undefined;
  const visit = (node: TreeNode) => {
    if (found) return;
    if (node.id === id) found = node;
    else for (const child of node.children ?? []) visit(child);
  };
  for (const node of tree?.nodes ?? []) visit(node);
  return found;
}

/**
 * 문서/메일 count: every document candidate (the docs view lists all of them; "일치만" narrows to
 * keyword matches). `/tree` `docs.candidate_count`, else the summary's `document_candidates`,
 * else the match count of servers that only page matches.
 */
export function docsCount(input: Pick<TreeModelInput, "summary" | "tree">): number | undefined {
  const node = findServerNode(input.tree, "docs");
  if (typeof node?.candidate_count === "number") return node.candidate_count;
  const counts = input.summary?.summary?.counts;
  if (typeof counts?.document_candidates === "number") return counts.document_candidates;
  return node?.count ?? counts?.docs;
}

/** Indicators label: the server's `display_label` ("지표 후보" while no detection rule applied). */
export function indicatorsLabel(tree: RunTree | undefined, fallback: string): string {
  const node = findServerNode(tree, "indicators");
  if (!node) return fallback;
  return node.label || (node.rule_count ? fallback : "지표 후보");
}

/** Sum of per-grade flag counts; undefined when nothing is flagged. */
export function sumFlagCounts(
  list: ReadonlyArray<Partial<Record<Grade, number>> | undefined>,
): Partial<Record<Grade, number>> | undefined {
  const sum: Record<Grade, number> = { A: 0, B: 0, C: 0 };
  for (const counts of list) for (const grade of GRADES) sum[grade] += counts?.[grade] ?? 0;
  return sum.A + sum.B + sum.C > 0 ? sum : undefined;
}
