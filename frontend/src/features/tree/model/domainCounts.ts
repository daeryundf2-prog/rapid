import type { RunTree, TreeNode } from "../../../api/runs";
import { RECORD_FIELD_KEYS, recordFieldsKey } from "../../../contracts/collection";
import type { IconName } from "../../../icons";
import {
  ANALYSIS_NODES,
  type AnalysisNodeId,
  isPartialResult,
  latestForNode,
  nodeStateIcon,
  nodeStateLabel,
} from "../../analysis/kinds";
import type { DomainTarget } from "../domains/targets";
import { analysisEmptyReason, analysisSubCount, serverAnalysisState, UNKNOWN_COUNT } from "./analysisCounts";
import { docsCount, findServerNode, mergedKindNode } from "./serverTree";
import type { TreeModelInput } from "./types";

export const NO_DATA_REASON = "이 처리 작업에는 해당 데이터가 없습니다";
/** WHY: a partly read source shows what was found so far; its 0 is not evidence of absence. */
export const PARTIAL_ZERO_REASON = "일부만 처리해서, 0건이어도 없다고 단정할 수 없습니다";

export interface DomainCount {
  count: number | string | undefined;
  disabledReason?: string;
  marker?: string;
  note?: string;
  icon?: IconName;
  /** Analysis nodes: the job never ran on this run (known from the job list / tree). */
  neverRan?: boolean;
  /**
   * Live run (R4 V1): the kind's provider has not finished (pending / running / skipped …), so the
   * node stays visible but dimmed and not openable with the server's reason — never hidden as empty.
   */
  live?: boolean;
}

/** Marker of a kind node of a live run, by its provider task `state` (completed = none). */
export const LIVE_KIND_STATE_LABEL: Record<string, string> = {
  pending: "대기",
  queued: "대기",
  running: "처리 중",
  partial: "일부 완료",
  skipped: "건너뜀",
  cancelled: "취소됨",
  canceled: "취소됨",
  failed: "실패",
};

/** Fallback reason of a live kind node the server sent without one. */
export const LIVE_PENDING_REASON = "처리 작업이 아직 이 그룹을 처리하지 않았습니다";

/** Live-run state of a kind node: disabled with the server reason, or a marker on a partial kind. */
export function liveKindState(kindNode: TreeNode): DomainCount | undefined {
  const state = typeof kindNode.state === "string" ? kindNode.state : "";
  if (kindNode.disabled) {
    return {
      count: undefined,
      disabledReason: kindNode.reason || LIVE_PENDING_REASON,
      marker: LIVE_KIND_STATE_LABEL[state] ?? "처리 중",
      live: true,
    };
  }
  if (state && state !== "completed" && LIVE_KIND_STATE_LABEL[state]) {
    return { count: kindNode.count, marker: LIVE_KIND_STATE_LABEL[state] };
  }
  return undefined;
}

/** 통합 보기 node of a run without a derived set (older run, or the step failed). */
export const NO_DERIVED_REASON =
  "통합 보기 결과가 없습니다. 명령 팔레트의 '통합 보기 다시 만들기'로 만드세요";

/** WHY: reason shown when a category node has no matching artifact rows in this run. */
export const NO_USER_ACTIVITY_REASON = "이 처리 작업에 해당 행위 범주의 아티팩트 행이 없습니다";
export const NO_INSTALLED_PROGRAMS_REASON = "이 처리 작업에 설치 프로그램 증거 행이 없습니다";

/** U-F7 reason of an analysis node that never ran. */
export const NEVER_RAN_REASON = "분석 안 됨: 처리 단계에서 실행하면 결과가 여기에 나타납니다";

/** U-F7: why a node with this count state is hidden by default (undefined = shown). */
export function emptyNodeReason(state: DomainCount): string | undefined {
  if (state.live) return undefined;
  if (state.neverRan) return state.disabledReason ?? NEVER_RAN_REASON;
  if (state.count === 0) return state.disabledReason ?? NO_DATA_REASON;
  if (state.count === UNKNOWN_COUNT && state.disabledReason) return state.disabledReason;
  return undefined;
}

function analysisNodeCount(
  analysis: AnalysisNodeId,
  target: DomainTarget,
  input: TreeModelInput,
): DomainCount {
  const tree = input.tree;
  const node = ANALYSIS_NODES.find((n) => n.id === analysis);
  const completed = input.analyses?.find(
    (job) => (node?.kinds as string[] | undefined)?.includes(job.kind) && job.status === "completed",
  );
  const last = node ? latestForNode(input.analyses, node) : undefined;
  const status = input.analyses ? (last?.status ?? null) : serverAnalysisState(tree, analysis);
  const serverCount = findServerNode(tree, `analysis:${analysis}`)?.count;
  // No completed job: a cancelled / failed one that still wrote rows counts (partial result).
  const partial = completed
    ? undefined
    : input.analyses?.find(
        (job) => (node?.kinds as string[] | undefined)?.includes(job.kind) && isPartialResult(job),
      );
  const rowCount = completed
    ? completed.row_count
    : partial
      ? partial.row_count
      : !input.analyses && status === "completed"
        ? serverCount
        : undefined;
  // R3 §3.3 sub-view (타임스탬프 불일치, 복구됨(카빙)): the job summary's per-source / per-kind counts.
  const count = target.analysisCount
    ? analysisSubCount(
        target.analysisCount,
        (completed ?? partial)?.summary ??
          (input.analyses
            ? undefined
            : (findServerNode(tree, `analysis:${analysis}`)?.latest_completed ?? undefined)),
        rowCount,
      )
    : rowCount;
  // Never disabled: the results pane explains a never-ran / running / failed job itself.
  const stateMarker =
    status === "completed"
      ? undefined
      : partial && last?.analysis_id === partial.analysis_id
        ? `${nodeStateLabel(status)} · 부분 결과`
        : nodeStateLabel(status);
  // Never ran (known): hidden by default (U-F7). Unknown while the job list loads.
  const statusKnown = input.analyses !== undefined || input.tree !== undefined;
  return {
    count,
    marker: stateMarker,
    icon: status === "completed" ? undefined : nodeStateIcon(status),
    ...(statusKnown && status === null && count === undefined ? { neverRan: true } : {}),
    ...(statusKnown && status === null && target.neverRanReason
      ? { disabledReason: target.neverRanReason }
      : {}),
    ...(count === 0 && target.analysisCount
      ? {
          disabledReason: analysisEmptyReason(target, completed ?? partial) ?? NO_DATA_REASON,
        }
      : {}),
  };
}

function artifactNodeCount(target: DomainTarget, tree: RunTree | undefined): DomainCount {
  if (!tree) return { count: undefined };
  if (!target.kind) return { count: UNKNOWN_COUNT };
  const kindNode = mergedKindNode(tree, target.kind);
  // The run has no records of this kind at all.
  if (!kindNode) return known(0, true);
  // Live run (R4 V1): an unfinished provider's node is dimmed with the server reason.
  const liveState = liveKindState(kindNode);
  if (liveState?.live) return liveState;
  const zero = inventoryReason(kindNode, target.types) ?? zeroReason(kindNode);
  if (target.channelGroup) {
    // 이벤트 로그 › 채널별: `/tree` channel_groups (absent on outputs written before R3).
    if (!kindNode.channel_groups) return { count: 0, disabledReason: NO_CHANNEL_COUNTS_REASON };
    const group = kindNode.channel_groups.find((item) => item.id === target.channelGroup);
    if (!group) return known(0, true, zero);
    return typeof group.count === "number" ? known(group.count, true, zero) : { count: UNKNOWN_COUNT };
  }
  // A subset of an empty kind is empty too (F24): without this, a field / count-field node of a
  // kind with no rows read "건수 미상" and kept its 0-row domain (이벤트 로그) listed.
  const emptyKind = kindNode.count === 0;
  if (recordFieldsKey(target.fields)) {
    const count = fieldCount(kindNode, target);
    if (count !== undefined) return known(count, true, zero);
    return emptyKind ? known(0, true, zero) : { count: UNKNOWN_COUNT };
  }
  if (target.countField) {
    const value = (kindNode as unknown as Record<string, unknown>)[target.countField];
    if (typeof value === "number") return known(value, true, zero);
    return emptyKind ? known(0, true, zero) : { count: UNKNOWN_COUNT };
  }
  if (!target.types?.length) {
    const state = known(kindNode.count, true, zero);
    return liveState?.marker ? { ...state, marker: liveState.marker } : state;
  }
  const perType = kindNode.artifact_type_counts;
  if (perType && typeof perType === "object") {
    return known(
      target.types.reduce((sum, type) => sum + (typeof perType[type] === "number" ? perType[type] : 0), 0),
      true,
      zero,
    );
  }
  const typed = (kindNode.children ?? []).filter((child) => child.artifact_type);
  if (typed.length) {
    return known(
      typed
        .filter((child) => target.types?.includes(child.artifact_type as string))
        .reduce((sum, c) => sum + c.count, 0),
      true,
      zero,
    );
  }
  // Per-type counts unknown for this run: only an empty kind is known to be 0.
  return kindNode.count === 0 ? known(0, true, zero) : { count: UNKNOWN_COUNT };
}

/** WHY: evidence rows of an unread output are unknown, so the node of a joined view is neither 0 nor greyed out. */
function joinedNodeCount(node: TreeNode, emptyReason: string): DomainCount {
  if (!node.unreadable_outputs?.length) return known(node.count, true, emptyReason);
  return node.count
    ? { count: node.count, marker: "일부만 읽음", note: node.reason }
    : { count: UNKNOWN_COUNT, marker: "확인 못 함", note: node.reason };
}

/** Count / dimming of one domain node from `/tree`, the summary counts and the analysis jobs. */
export function domainNodeCount(target: DomainTarget, input: TreeModelInput): DomainCount {
  const tree = input.tree;
  const counts = input.summary?.summary?.counts;
  if (target.analysis) return analysisNodeCount(target.analysis, target, input);
  if (target.collection === "registry") {
    // 레지스트리 탐색기: the run's key-tree rows (windows-registry `registry-key-tree-node`).
    if (!tree) return { count: undefined };
    const keys = mergedKindNode(tree, "windows-registry")?.artifact_type_counts?.["registry-key-tree-node"];
    return typeof keys === "number" && keys > 0
      ? { count: keys }
      : { count: 0, disabledReason: registryTreeReason(mergedKindNode(tree, "windows-registry")) };
  }
  if (target.collection === "derived") {
    // 통합 보기: distinct values of the table (`/tree` `derived:<table>`); no set yet → hidden with the reason.
    if (!tree) return { count: undefined };
    const node = findServerNode(tree, `derived:${target.kind ?? ""}`);
    return node ? known(node.count, true) : { count: 0, disabledReason: NO_DERIVED_REASON };
  }
  if (target.collection === "user-activity") {
    // WHY: one node per action category, 0-count artifact rows kept (`/tree` `user-activity:<category>`).
    if (!tree) return { count: undefined };
    const node = findServerNode(tree, `user-activity:${target.kind ?? ""}`);
    return node
      ? joinedNodeCount(node, NO_USER_ACTIVITY_REASON)
      : { count: 0, disabledReason: NO_USER_ACTIVITY_REASON };
  }
  if (target.collection === "installed-programs") {
    // WHY: a flat API-derived artifact grid (`/tree` node `installed-programs`), unlike user-activity's per-category nodes.
    if (!tree) return { count: undefined };
    const node = findServerNode(tree, "installed-programs");
    return node
      ? joinedNodeCount(node, NO_INSTALLED_PROGRAMS_REASON)
      : { count: 0, disabledReason: NO_INSTALLED_PROGRAMS_REASON };
  }
  if (target.collection === "files" && target.fileScope && !target.fileCategory) {
    if (!tree) return { count: undefined };
    const count = findServerNode(tree, "files")?.inventory_count;
    return typeof count === "number"
      ? known(count, true, "이 처리 작업에 기록된 후보 외 파일이 없습니다")
      : { count: 0, disabledReason: NO_INVENTORY_REASON };
  }
  if (target.collection === "files" && !target.fileCategory) return known(counts?.files, Boolean(counts));
  if (target.collection === "docs") return known(docsCount(input), Boolean(counts) || Boolean(tree));
  if (target.collection === "indicators") return known(counts?.indicators, Boolean(counts));
  if (target.collection === "timeline") return known(counts?.timeline_events, Boolean(counts));
  if (target.collection === "files" && target.fileCategory) {
    const files = findServerNode(tree, "files");
    if (!files?.children?.length) return { count: tree ? UNKNOWN_COUNT : undefined };
    return known(findServerNode(tree, `files:${target.fileCategory}`)?.count ?? 0, true);
  }
  if (target.collection === "artifacts") return artifactNodeCount(target, tree);
  return { count: undefined };
}

/**
 * Rows of a field-filtered node (`browser=` / `service=`) from the kind's `field_type_counts`:
 * the target's types (all types when it has none) of every value of every filtered field.
 * undefined = the server sent no counts for that field (older server).
 */
export function fieldCount(
  kindNode: TreeNode,
  target: Pick<DomainTarget, "types" | "fields">,
): number | undefined {
  let total: number | undefined;
  for (const field of RECORD_FIELD_KEYS) {
    const values = target.fields?.[field];
    if (!values?.length) continue;
    const byValue = kindNode.field_type_counts?.[field];
    if (!byValue) return undefined;
    let sum = 0;
    for (const value of values) {
      for (const [type, count] of Object.entries(byValue[value] ?? {})) {
        if (!target.types?.length || target.types.includes(type)) sum += count;
      }
    }
    // Several filtered fields AND together: the smallest count bounds the rows.
    total = total === undefined ? sum : Math.min(total, sum);
  }
  return total;
}

/** Nouns of the inventory rows behind M4's empty-node reasons, by inventory type. */
const INVENTORY_NOUNS: Readonly<Record<string, string>> = {
  "email-container-inventory": "메일 컨테이너(PST/OST)",
  "kakaotalk-app-inventory": "카카오톡 프로필",
};

/**
 * Typed nodes whose emptiness an inventory explains (r2 console fix M4): 메일·첨부·연락처·일정
 * are empty while the PST/OST tools are off or missing; 카카오톡 메시지 while the chat DB stays
 * encrypted. Statuses that produced rows (`normalized`, `decrypted`) are no reason.
 */
const INVENTORY_EXPLAINS: ReadonlyArray<{
  inventory: string;
  types: readonly string[];
  ok: readonly string[];
}> = [
  {
    inventory: "email-container-inventory",
    types: ["email-message", "email-attachment", "contact", "calendar-event"],
    ok: ["normalized"],
  },
  { inventory: "kakaotalk-app-inventory", types: ["kakaotalk-message"], ok: ["decrypted"] },
];

/**
 * Korean reason of an empty typed node from the kind's `inventory_notes`: "메일 컨테이너(PST/OST)
 * 2개: 외부 도구 실행 꺼짐(기본값) — RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1 …". undefined = none.
 */
export function inventoryReason(
  kindNode: TreeNode,
  types: readonly string[] | undefined,
): string | undefined {
  if (!types?.length || !kindNode.inventory_notes?.length) return undefined;
  const parts: string[] = [];
  for (const rule of INVENTORY_EXPLAINS) {
    if (!types.every((type) => rule.types.includes(type))) continue;
    for (const note of kindNode.inventory_notes) {
      if (note.artifact_type !== rule.inventory || rule.ok.includes(note.status)) continue;
      const why = note.reason || note.status_label || note.status;
      parts.push(`${INVENTORY_NOUNS[note.artifact_type] ?? note.artifact_type} ${note.count}개: ${why}`);
    }
  }
  return parts.length ? parts.slice(0, 2).join("; ") : undefined;
}
/** Why the 이벤트 로그 channel nodes are empty on an output written before the channel counts (R3). */
export const NO_CHANNEL_COUNTS_REASON =
  "이 처리 작업의 이벤트 로그 출력에는 채널별 건수가 없습니다. 이벤트 로그를 다시 수집하면 나타납니다";

/** WHY: shown when the run's files output recorded no inventory (docs/rapidtriage-output-schemas.md). */
export const NO_INVENTORY_REASON =
  "이 처리 작업의 파일 출력에는 인벤토리가 없습니다. 선택한 범주의 후보만 기록되었습니다";

export const PROVIDER_NOT_RUN = "제공자 ";

const SKIP_STATUS_LABEL: Record<string, string> = {
  skipped: `${PROVIDER_NOT_RUN}건너뜀`,
  "failed-isolated": `${PROVIDER_NOT_RUN}실패`,
  failed: `${PROVIDER_NOT_RUN}실패`,
  partial: "일부만 수집",
};

/**
 * Why a 0-count node of this kind is empty: "데이터 없음" (NO_DATA_REASON, the provider ran and
 * found nothing) or "제공자 건너뜀(사유)" from the kind's `collection_status` /
 * `skip_reasons` / `collection_notes` (tree.py exposes the status only when not "completed").
 */
export function zeroReason(kindNode: TreeNode): string {
  const status = kindNode.collection_status ?? "";
  const label = SKIP_STATUS_LABEL[status];
  if (!label) return NO_DATA_REASON;
  const reasons = [
    ...Object.keys(kindNode.skip_reasons ?? {}),
    ...(kindNode.skip_reason ? [kindNode.skip_reason] : []),
    ...(kindNode.collection_notes ?? []),
  ].filter(Boolean);
  const why = reasons.length ? reasons.slice(0, 2).join("; ") : "사유 미기재";
  return status === "partial" ? `${PARTIAL_ZERO_REASON} · ${label}(${why})` : `${label}(${why})`;
}

function known(count: number | undefined, loaded: boolean, emptyReason = NO_DATA_REASON): DomainCount {
  if (count === undefined) return { count: undefined };
  return loaded && count === 0 ? { count, disabledReason: emptyReason } : { count };
}

/** 레지스트리 탐색기 without key-tree rows. */
export const NO_REGISTRY_TREE_REASON = "이 처리 작업에는 레지스트리 키 트리 행이 없습니다";

/** WHY: missing evidence is explained with the registry collector's own state, when it recorded one. */
function registryTreeReason(kindNode: TreeNode | undefined): string {
  if (!kindNode) return NO_REGISTRY_TREE_REASON;
  const why = zeroReason(kindNode);
  return why === NO_DATA_REASON ? NO_REGISTRY_TREE_REASON : `${NO_REGISTRY_TREE_REASON} · ${why}`;
}
