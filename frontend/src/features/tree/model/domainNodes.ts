/** The forensic domain nodes of the tree: the `DOMAINS` table with counts, notes and routes. */

import { filesInventoryCategory } from "../../../api/collections";
import type { RunTree } from "../../../api/runs";
import type { ColumnFilter } from "../../../contracts/collection";
import { RECORD_FIELD_KEYS, recordFieldsKey } from "../../../contracts/collection";
import {
  CHANNEL_FILTER_COLUMN,
  CHANNEL_GROUP_FILTER_COLUMN,
  parseChannelFilterValue,
} from "../../filters/filterModel";
import type { Grade } from "../../flags/catalog";
import { DOMAINS, targetKey } from "../domains";
import { type DomainNodeDef, type DomainTarget, NON_EVIDENCE_NOTE, orderGroup } from "../domains/targets";
import { type DomainCount, domainNodeCount, emptyNodeReason, NO_DATA_REASON } from "./domainCounts";
import { findServerNode, indicatorsLabel, mergedKindNode, sumFlagCounts } from "./serverTree";
import type { DomainRoute, TreeModelInput, TreeModelNode } from "./types";

/** Full route of a domain node (the tree navigates with it; `types=` / `ext=` ride in the URL). */
export function domainRoute(target: DomainTarget): DomainRoute {
  const route: DomainRoute = { collection: target.collection };
  if (target.kind) route.kind = target.kind;
  if (target.dir !== undefined) route.dir = target.dir;
  if (target.fileScope) route.category = filesInventoryCategory(target.fileCategory);
  else if (target.fileCategory) route.category = target.fileCategory;
  if (target.types?.length) route.types = [...target.types];
  if (target.ext?.length) route.ext = [...target.ext];
  if (target.cols?.length) route.cols = [...target.cols];
  if (target.cf?.length) route.cf = target.cf.map((filter) => ({ ...filter }));
  if (recordFieldsKey(target.fields)) {
    route.fields = Object.fromEntries(
      RECORD_FIELD_KEYS.filter((key) => target.fields?.[key]?.length).map((key) => [
        key,
        [...(target.fields?.[key] ?? [])],
      ]),
    );
  }
  return route;
}

/**
 * A files category node whose server node exists only in the inventory (`files:<id>` with
 * `inventory_only`, a category the scan did not select) opens the inventory scope.
 */
function effectiveTarget(target: DomainTarget, tree: RunTree | undefined): DomainTarget {
  if (target.collection !== "files" || !target.fileCategory || target.fileScope) return target;
  const node = findServerNode(tree, `files:${target.fileCategory}`);
  return node?.inventory_only || node?.source === "inventory"
    ? { ...target, fileScope: "inventory" }
    : target;
}

/**
 * Domain header count (over the flattened nodes, sub-nodes included; groups, catch-alls and
 * column-filtered views never add): evidence records, each kind once. A kind with a kind-wide node in the
 * domain counts that node minus its `nonEvidence` / `detail` typed nodes (string candidates,
 * Prefetch reference paths, the registry key tree never inflate the header); a kind with only
 * typed nodes counts the sum of its typed evidence nodes. Non-artifact nodes (files, analyses,
 * indicators) do not add. undefined = no artifact count known.
 */
export function domainTotal(
  nodes: readonly DomainNodeDef[],
  counts: ReadonlyArray<number | string | undefined>,
): number | undefined {
  const typed = new Map<string, number>();
  const excluded = new Map<string, number>();
  const wide = new Map<string, number>();
  let anyKnown = false;
  // 통합 보기: each table's distinct values (the tables do not repeat one another's values).
  let derived = 0;
  nodes.forEach((node, index) => {
    const count = counts[index];
    const t = node.target;
    if (t.collection === "derived" && typeof count === "number") {
      anyKnown = true;
      derived += count;
      return;
    }
    if (t.collection !== "artifacts" || !t.kind || typeof count !== "number") return;
    // Catch-alls span domains, groups repeat their leaves, filtered views repeat their types.
    if (node.catchAll || node.children?.length || node.fieldChildren || t.cf?.length) return;
    if (recordFieldsKey(t.fields)) return;
    anyKnown = true;
    if (!t.types?.length) wide.set(t.kind, count);
    else if (node.nonEvidence || node.detail) excluded.set(t.kind, (excluded.get(t.kind) ?? 0) + count);
    else typed.set(t.kind, (typed.get(t.kind) ?? 0) + count);
  });
  if (!anyKnown) return undefined;
  let total = derived;
  for (const [kind, count] of wide) total += Math.max(0, count - (excluded.get(kind) ?? 0));
  for (const [kind, count] of typed) if (!wide.has(kind)) total += count;
  return total;
}

/** Tooltip of a field-filtered node: the server pages only the matching rows. */
function fieldsNote(target: DomainTarget): string {
  const parts = RECORD_FIELD_KEYS.filter((key) => target.fields?.[key]?.length).map(
    (key) => `${key}=${(target.fields?.[key] ?? []).join("|")}`,
  );
  return `서버 필터: ${parts.join(", ")}`;
}

/**
 * Children of a `fieldChildren` node (데스크톱 메신저 › 앱별 보기): one server-filtered node per
 * value of the field with rows of the node's types (`/tree` `field_type_counts`), in Korean order;
 * values without such rows get no node.
 */
export function fieldChildDefs(node: DomainNodeDef, tree: RunTree | undefined): DomainNodeDef[] {
  const spec = node.fieldChildren;
  const kind = node.target.kind;
  if (!spec || !kind) return [];
  const byValue = mergedKindNode(tree, kind)?.field_type_counts?.[spec.field] ?? {};
  const defs: DomainNodeDef[] = [];
  for (const [value, perType] of Object.entries(byValue)) {
    const rows = spec.types.reduce((sum, type) => sum + (perType[type] ?? 0), 0);
    if (!value || rows <= 0) continue;
    defs.push({
      id: `${node.id}:${value}`,
      label: value,
      target: { collection: "artifacts", kind, types: [...spec.types], fields: { [spec.field]: [value] } },
      ...(node.typeLabels ? { typeLabels: node.typeLabels } : {}),
    });
  }
  return orderGroup(defs);
}

/**
 * Tooltip of a column-filtered node: channel filters run on the server, analysis `details` keys
 * too (`analysisCount` nodes), the others on the loaded rows.
 */
function filteredNote(target: DomainTarget, tree: RunTree | undefined): string {
  const isChannel = (f: ColumnFilter) =>
    f.col === CHANNEL_FILTER_COLUMN || f.col === CHANNEL_GROUP_FILTER_COLUMN;
  const others = (target.cf ?? []).filter((f) => !isChannel(f));
  const parts: string[] = [];
  const names = (target.cf ?? [])
    .filter((f) => f.col === CHANNEL_FILTER_COLUMN)
    .flatMap((f) => parseChannelFilterValue(f.value));
  if (names.length) parts.push(`서버 채널 필터(정확히 일치): ${names.join(", ")}`);
  if (target.channelGroup) {
    const group = mergedKindNode(tree, target.kind ?? "")?.channel_groups?.find(
      (item) => item.id === target.channelGroup,
    );
    const listed = group?.channels ?? [];
    const shown = listed.slice(0, 5).join(", ") + (listed.length > 5 ? ` 외 ${listed.length - 5}개` : "");
    parts.push(
      target.channelGroup === "services"
        ? "서버 채널 그룹 필터: System 채널의 Service Control Manager 공급자"
        : `서버 채널 그룹 필터${shown ? `: ${shown}` : ""}`,
    );
  }
  if (others.length) {
    const filters = others.map((f) => `${f.col.replace(/^f:/, "")} ${f.op} ${f.value}`).join(", ");
    parts.push(target.analysisCount ? `서버 필터: ${filters}` : `불러온 행에 열 필터 적용: ${filters}`);
  }
  return parts.join(" · ");
}

/**
 * A domain's count badge. The total leaves out catch-all and filtered views (they span domains),
 * so a domain holding only those read "0" over a child with rows (메신저·메일 0 › 문서/메일 색인
 * 6). Then the largest child count is shown — a lower bound, exact for one child — so a 0 always
 * means nothing to open.
 */
export function domainBadgeCount(total: number, children: readonly Pick<TreeModelNode, "count">[]): number {
  if (total > 0) return total;
  let largest = 0;
  for (const child of children)
    if (typeof child.count === "number" && child.count > largest) largest = child.count;
  return largest;
}

export const CHECKED_EMPTY_LABEL = "검사함 · 없음";

const CHECKED_EMPTY_DOMAINS: ReadonlySet<string> = new Set(["incident", "anti-forensics"]);

function isCheckedEmptyDomainNode(
  domainId: string,
  target: DomainTarget,
  input: TreeModelInput,
  state: DomainCount,
): boolean {
  if (!CHECKED_EMPTY_DOMAINS.has(domainId)) return false;
  if (state.count !== 0 || state.neverRan || state.live) return false;
  if (state.disabledReason !== NO_DATA_REASON) return false;
  if (target.collection === "artifacts") {
    return Boolean(target.kind && mergedKindNode(input.tree, target.kind));
  }
  if (target.collection === "indicators") {
    return input.summary?.summary?.counts?.indicators === 0;
  }
  return false;
}

export function domainNodes(input: TreeModelInput): TreeModelNode[] {
  return DOMAINS.map<TreeModelNode>((domain) => {
    const flat: Array<{ def: DomainNodeDef; count: number | string | undefined }> = [];
    // Flagged rows per kind under this domain (each kind once): the domain's 특이사항 badge.
    const domainFlags = new Map<string, Partial<Record<Grade, number>>>();
    const toModel = (node: DomainNodeDef): TreeModelNode => {
      const target = effectiveTarget(node.target, input.tree);
      const state = domainNodeCount(target, input);
      flat.push({ def: node, count: state.count });
      const route = domainRoute(target);
      const label =
        node.target.collection === "indicators" ? indicatorsLabel(input.tree, node.label) : node.label;
      const childDefs = node.fieldChildren ? fieldChildDefs(node, input.tree) : node.children;
      const children = childDefs?.map(toModel);
      const flagCounts =
        target.collection === "artifacts" &&
        target.kind &&
        !target.types?.length &&
        !target.cf?.length &&
        !recordFieldsKey(target.fields)
          ? mergedKindNode(input.tree, target.kind)?.flag_counts
          : undefined;
      if (flagCounts && target.kind) domainFlags.set(target.kind, flagCounts);
      const checkedEmpty = isCheckedEmptyDomainNode(domain.id, target, input, state);
      const ownReason = checkedEmpty ? undefined : emptyNodeReason(state);
      const hiddenReason = children?.length
        ? children.every((child) => child.hiddenReason)
          ? (ownReason ?? children[0]?.hiddenReason)
          : undefined
        : ownReason;
      return {
        id: `domain:${domain.id}:${node.id}`,
        label,
        count: state.count,
        route: {
          collection: route.collection,
          ...(route.kind ? { kind: route.kind } : {}),
          ...(route.category ? { category: route.category } : {}),
        },
        target: route,
        selectKey: targetKey(target),
        disabledReason: checkedEmpty ? undefined : state.disabledReason,
        marker: state.marker,
        icon: state.icon ?? node.icon,
        ...(children?.length ? { children } : {}),
        ...(node.note ? { note: node.note } : {}),
        ...(node.nonEvidence ? { dimmed: true, note: NON_EVIDENCE_NOTE } : {}),
        ...(target.cf?.length && !node.nonEvidence ? { note: filteredNote(target, input.tree) } : {}),
        ...(node.note && !node.nonEvidence ? { note: node.note } : {}),
        ...(recordFieldsKey(target.fields) && !node.note ? { note: fieldsNote(target) } : {}),
        ...(flagCounts && Object.values(flagCounts).some((n) => (n ?? 0) > 0) ? { flagCounts } : {}),
        ...(hiddenReason ? { hiddenReason } : {}),
        ...(checkedEmpty ? { checkedEmpty: true } : {}),
        ...(state.live ? { dimmed: true } : {}),
      };
    };
    const children = domain.nodes.map(toModel);
    const domainFlagCounts = sumFlagCounts([...domainFlags.values()]);
    const total = domainTotal(
      flat.map((entry) => entry.def),
      flat.map((entry) => entry.count),
    );
    let count = total === undefined ? undefined : domainBadgeCount(total, children);
    // WHY: without filesystem artifacts the parent badge keeps the combined file count; only the inventory child counts inventory-only rows.
    if (domain.id === "filesystem" && total === 0) {
      const files = findServerNode(input.tree, "files");
      if (typeof files?.inventory_count === "number") {
        const candidates = files.count ?? input.summary?.summary?.counts?.files ?? 0;
        count = Math.max(count ?? 0, candidates + files.inventory_count);
      }
    }
    const domainCheckedEmpty =
      CHECKED_EMPTY_DOMAINS.has(domain.id) && count === 0 && children.some((child) => child.checkedEmpty);
    const [onlyChild] = children;
    // WHY: a domain with exactly one node (N19 evidence: the duplicate installed-programs label forced two clicks) opens its collection on one click.
    if (domain.nodes.length === 1 && onlyChild) {
      return {
        ...onlyChild,
        id: `domain:${domain.id}`,
        label: domain.label,
        icon: onlyChild.icon ?? domain.icon,
        strongCount: true,
        ...(domainFlagCounts ? { flagCounts: domainFlagCounts } : {}),
      };
    }
    return {
      id: `domain:${domain.id}`,
      label: domain.label,
      icon: domain.icon,
      count,
      strongCount: true,
      route: children[0]?.route ?? { collection: "artifacts" },
      noSelect: true,
      toggleOnly: true,
      children,
      ...(domainFlagCounts ? { flagCounts: domainFlagCounts } : {}),
      ...(domainCheckedEmpty ? { checkedEmpty: true } : {}),
      ...(children.length && children.every((child) => child.hiddenReason)
        ? { hiddenReason: "이 계열의 노드가 모두 비어 있습니다" }
        : {}),
    };
  });
}
