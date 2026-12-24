import type { AnalysisState, AnalysisStatus } from "../../api/analyses";
import type { ReviewCounts, SavedSearch } from "../../api/caseDb";
import { filesInventoryCategory } from "../../api/collections";
import type { EvidencePartition, EvidenceSource } from "../../api/dashboard";
import type { CanonicalCounts, RunSummary, RunTree, TreeNode } from "../../api/runs";
import type {
  CollectionId,
  ColumnFilter,
  RecordFieldFilters,
  ReviewStatus,
} from "../../contracts/collection";
import { RECORD_FIELD_KEYS, recordFieldsKey } from "../../contracts/collection";
import type { IconName } from "../../icons";
import { CARVE_KINDS } from "../analysis/analysisForm";
import {
  ANALYSIS_NODES,
  isPartialResult,
  latestForNode,
  nodeStateIcon,
  nodeStateLabel,
} from "../analysis/kinds";
import {
  CHANNEL_FILTER_COLUMN,
  CHANNEL_GROUP_FILTER_COLUMN,
  parseChannelFilterValue,
} from "../filters/filterModel";
import { GRADES, type Grade, ruleById } from "../flags/catalog";
import type { CaseRoute } from "./adapter";
import { groupByCategory, kindIcon } from "./categories";
import {
  DOMAINS,
  type DomainNodeDef,
  type DomainTarget,
  NON_EVIDENCE_NOTE,
  orderGroup,
  targetKey,
} from "./domains";

export type RouteTail = Omit<CaseRoute, "runId">;

/** Route a domain node opens: the tail plus its server / loaded-row filters. */
export type DomainRoute = RouteTail & {
  types?: string[];
  ext?: string[];
  cols?: string[];
  cf?: ColumnFilter[];
  /** 특이사항 nodes (U-F4): `flag=` / `flag_grade=`. */
  flags?: string[];
  flagGrade?: Grade;
  /** Exact record-field filters (`browser=` / `service=`, server-side). */
  fields?: RecordFieldFilters;
  /** 파일 시스템 탐색기 folder (`dir=`; `""` = volume root). */
  dir?: string;
};

export interface TreeModelNode {
  /** Unique, stable id (also the DOM key). */
  id: string;
  label: string;
  /** Number or short text ("17/24"); undefined = no count shown. */
  count?: number | string;
  route: RouteTail;
  children?: TreeModelNode[];
  /** Korean reason the node cannot be opened now (U3). */
  disabledReason?: string;
  /** Overrides plain navigation (saved searches). */
  activate?: () => void;
  /** Leading glyph (category / kind / evidence nodes). */
  icon?: IconName;
  /** Bold count (category parents, X11). */
  strongCount?: boolean;
  /** Shortcut node whose route another node owns: never rendered as selected. */
  noSelect?: boolean;
  /** Short marker after the label ("선택됨"). */
  marker?: string;
  /** Domain nodes: the full route to open (kind + `types=` / `ext=` / `cols=` / `cf=` filters). */
  target?: DomainRoute;
  /** Domain nodes: selected when the current route has this key (`targetKey`). */
  selectKey?: string;
  /** Group headers (domains, 전체 보기): click / Enter expands or collapses; never navigates. */
  toggleOnly?: boolean;
  /** Openable but dimmed (non-evidence string pivots); `note` says why. */
  dimmed?: boolean;
  /** Tooltip of an openable node (dimmed / skipped-provider explanations). */
  note?: string;
  /** Kind nodes: flagged rows per highest grade (`/tree` `flag_counts`), shown as a badge. */
  flagCounts?: Partial<Record<Grade, number>>;
  /**
   * U-F7: why the node is hidden by default (count 0, never-run analysis, kind absent from the
   * run). Groups and domains are hidden when every child is.
   */
  hiddenReason?: string;
  /** WHY: Question nodes name the evidence list they open, so a count always says what it counts. */
  opens?: string;
  checkedEmpty?: boolean;
}

export interface TreeModelInput {
  summary?: RunSummary;
  tree?: RunTree;
  review?: ReviewCounts;
  saved?: SavedSearch[];
  live?: { active: boolean; completed: number | null; total: number | null };
  onOpenSavedSearch?: (search: SavedSearch) => void;
  /** `GET /api/runs/{id}/dashboard` evidence_source (X2/X17). */
  evidence?: EvidenceSource;
  /** `GET /api/runs/{id}/analyses` (newest first); undefined while unknown. */
  analyses?: AnalysisState[];
}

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

export function formatBytes(size: number | null | undefined): string {
  if (typeof size !== "number" || !Number.isFinite(size)) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = size;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(unit === 0 ? 0 : value >= 100 ? 0 : 1)} ${units[unit]}`;
}

export function partitionLabel(partition: EvidencePartition): string {
  const fs =
    partition.filesystem && partition.filesystem !== "unknown"
      ? partition.filesystem.toUpperCase()
      : "알 수 없음";
  return `파티션 ${partition.number} (${fs}, ${formatBytes(partition.size_bytes)})`;
}

const UNSELECTED_PARTITION =
  "이 파티션은 복구 대상으로 선택되지 않았습니다 — 파일 목록은 선택된 파티션만 있습니다";

/** 증거 소스 → image (files + artifacts) → partitions (X2/X17). */
export function evidenceNode(
  evidence: EvidenceSource | undefined,
  counts: CanonicalCounts | undefined,
): TreeModelNode {
  const root: TreeModelNode = {
    id: "evidence",
    label: "증거 소스",
    icon: "hard-drive",
    route: { collection: "intake" },
    noSelect: true,
  };
  if (!evidence) return root;
  const items = counts ? (counts.files ?? 0) + (counts.artifacts ?? 0) : undefined;
  const partitions = evidence.partitions.map<TreeModelNode>((partition, index) => ({
    // The start sector is unique on disk; partition numbers are not guaranteed to be (a 0-based
    // GPT table once produced two "파티션 1" rows, and a duplicate id blanked the whole console).
    id: `evidence:partition:${partition.start_sector ?? `#${index}`}`,
    label: partitionLabel(partition),
    icon: "partition",
    marker: partition.selected ? "선택됨" : undefined,
    route: { collection: "files" },
    noSelect: true,
    disabledReason: partition.selected ? undefined : UNSELECTED_PARTITION,
  }));
  return {
    ...root,
    count: 1,
    children: [
      {
        id: "evidence:source",
        label: evidence.name,
        count: items,
        icon: evidence.kind === "folder" ? "folder" : "hard-drive",
        route: { collection: "files" },
        noSelect: true,
        children: partitions.length ? partitions : undefined,
      },
    ],
  };
}

function findServerNode(tree: RunTree | undefined, id: string): TreeNode | undefined {
  let found: TreeNode | undefined;
  const visit = (node: TreeNode) => {
    if (found) return;
    if (node.id === id) found = node;
    else for (const child of node.children ?? []) visit(child);
  };
  for (const node of tree?.nodes ?? []) visit(node);
  return found;
}

const ANALYSIS_STATUSES: readonly AnalysisStatus[] = [
  "queued",
  "running",
  "completed",
  "failed",
  "cancelled",
];

/** Newest job state of an analysis node from the server tree (`analysis:<node>`), null = never ran. */
function serverAnalysisState(tree: RunTree | undefined, nodeId: string): AnalysisStatus | null {
  const state = findServerNode(tree, `analysis:${nodeId}`)?.state;
  const status = state && typeof state === "object" ? state.status : undefined;
  return status && (ANALYSIS_STATUSES as readonly string[]).includes(status)
    ? (status as AnalysisStatus)
    : null;
}

export const NO_DATA_REASON = "이 처리 작업에는 해당 데이터가 없습니다";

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
/** Count of a node whose number the server tree cannot give yet (P4 adds them). */
export const UNKNOWN_COUNT = "—";

export interface DomainCount {
  count: number | string | undefined;
  disabledReason?: string;
  marker?: string;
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
  "통합 보기 결과가 없습니다 — 명령 팔레트의 '통합 보기 다시 만들기'로 만드세요";

/** WHY: reason shown when a category node has no matching artifact rows in this run. */
export const NO_USER_ACTIVITY_REASON = "이 처리 작업에 해당 행위 범주의 아티팩트 행이 없습니다";
export const NO_INSTALLED_PROGRAMS_REASON = "이 처리 작업에 설치 프로그램 증거 행이 없습니다";

/** U-F7 reason of an analysis node that never ran. */
export const NEVER_RAN_REASON = "분석 안 됨 — 처리 단계에서 실행하면 결과가 여기에 나타납니다";

/**
 * Count of an analysis sub-view from a job summary (`source_counts` / `kind_counts`): the sum
 * over `keys` (every key when empty); undefined while the summary has no such counts (an older
 * analysis: the sub-view then shows "—" instead of the whole row count).
 */
export function analysisSubCount(
  spec: { field: string; keys: readonly string[] },
  summary: Record<string, unknown> | undefined,
  rowCount: number | undefined,
): number | string | undefined {
  if (rowCount === undefined) return undefined;
  const counts = summary?.[spec.field];
  if (!counts || typeof counts !== "object") return UNKNOWN_COUNT;
  const entries = Object.entries(counts as Record<string, unknown>);
  return entries
    .filter(([key]) => spec.keys.length === 0 || spec.keys.includes(key))
    .reduce((sum, [, value]) => sum + (typeof value === "number" ? value : 0), 0);
}

/** Values of an analysis sub-view's `f:<key>` filter (comma = any of). */
function subViewValues(target: DomainTarget, col: string): string[] {
  return (target.cf ?? [])
    .filter((filter) => filter.col === col)
    .flatMap((filter) => filter.value.split(","))
    .map((value) => value.trim())
    .filter(Boolean);
}

const LOGFILE_STATUS_REASONS: Readonly<Record<string, string>> = {
  absent: "$LogFile 입력 없음 — 이미지에서 $LogFile을 추출하지 못했거나 추출한 $MFT 옆에 $LogFile이 없습니다",
  disabled: "$LogFile 파싱 꺼짐 — NTFS 메타 분석을 $LogFile 파싱을 켜고 다시 실행하면 나타납니다",
};

const MISMATCH_STATUS_REASONS: Readonly<Record<string, string>> = {
  disabled: "타임스탬프 불일치 판정 꺼짐 — NTFS 메타 분석을 불일치 판정을 켜고 다시 실행하면 나타납니다",
  "no-mft": "$MFT를 파싱하지 못해 타임스탬프 불일치를 판정하지 않았습니다",
  "too-large": "$MFT가 파싱 한도를 넘어 타임스탬프 불일치를 판정하지 않았습니다(추출 파일은 보존됨)",
  too_large: "$MFT가 파싱 한도를 넘어 타임스탬프 불일치를 판정하지 않았습니다(추출 파일은 보존됨)",
};

/** ntfs-meta extraction targets (`summary.skipped[].target`) each row source is parsed from. */
const SOURCE_EXTRACTION_TARGETS: Readonly<Record<string, readonly string[]>> = {
  mft: ["mft"],
  usn: ["usn_journal"],
  "timestamp-mismatch": ["mft"],
  "logfile-transaction": ["logfile"],
  "volume-information": ["boot"],
};

const VOLUME_STATUS_REASONS: Readonly<Record<string, string>> = {
  absent: "$Boot·$MFT 추출 파일이 없어 볼륨 정보 행을 만들지 않았습니다",
  "not-decoded": "$Boot(VBR)·$Volume 레코드를 해석하지 못해 볼륨 정보 행을 만들지 않았습니다",
};

const EXTRACTION_TARGET_LABELS: Readonly<Record<string, string>> = {
  mft: "$MFT",
  usn_journal: "USN 저널($UsnJrnl:$J)",
  logfile: "$LogFile",
  boot: "$Boot",
};

/** Reason of an ntfs-meta job that read only $Boot because Sleuth Kit is missing (R6 S2). */
export const BOOT_ONLY_NATIVE_REASON =
  "Sleuth Kit이 없어 $Boot만 읽음 — $MFT·USN·$LogFile 미추출. Sleuth Kit(mmls·fls·icat)을 PATH에 설치한 뒤 NTFS 메타 분석을 다시 실행하세요";

/**
 * Why an ntfs-meta sub-view is empty because its input was never extracted: the Sleuth Kit-less
 * $Boot-only fallback (`extraction_status: "boot-only-native"`), else the job's `summary.skipped`
 * entry of the source's target ("$MFT 추출 안 됨 — <사유>").
 */
function skippedExtraction(summary: Record<string, unknown>, sources: readonly string[]): string | undefined {
  const targets = new Set(sources.flatMap((source) => SOURCE_EXTRACTION_TARGETS[source] ?? []));
  if (!targets.size) return undefined;
  if (summary.extraction_status === "boot-only-native" && !(targets.size === 1 && targets.has("boot"))) {
    return BOOT_ONLY_NATIVE_REASON;
  }
  const skipped = Array.isArray(summary.skipped) ? summary.skipped : [];
  for (const entry of skipped) {
    if (!entry || typeof entry !== "object") continue;
    const { target, reason } = entry as Record<string, unknown>;
    if (typeof target === "string" && targets.has(target)) {
      const name = EXTRACTION_TARGET_LABELS[target] ?? target;
      return `${name} 추출 안 됨${typeof reason === "string" && reason ? ` — ${reason}` : ""}`;
    }
  }
  return undefined;
}

/**
 * Why an analysis sub-view of a completed job is empty, when the job says so (R3 §3.3): $LogFile
 * without input / parsing off / unreadable (`logfile_status`), mismatch not judged
 * (`timestamp_mismatch_status`), carve signature kinds the job did not select (`options.kinds`).
 * undefined = the job ran it and found nothing (NO_DATA_REASON).
 */
export function analysisEmptyReason(
  target: DomainTarget,
  job: Pick<AnalysisState, "summary" | "options"> | undefined,
): string | undefined {
  if (!job) return undefined;
  const summary = job.summary ?? {};
  const sources = subViewValues(target, "f:source");
  const skipped = skippedExtraction(summary, sources);
  if (skipped) return skipped;
  if (sources.includes("volume-information")) {
    const status =
      typeof summary.volume_information_status === "string" ? summary.volume_information_status : "";
    if (VOLUME_STATUS_REASONS[status]) return VOLUME_STATUS_REASONS[status];
  }
  if (sources.includes("logfile-transaction")) {
    const status = typeof summary.logfile_status === "string" ? summary.logfile_status : "";
    if (status === "failed") {
      const error = typeof summary.logfile_error === "string" ? summary.logfile_error : "";
      return `$LogFile 읽기 실패${error ? ` — ${error}` : ""}`;
    }
    if (LOGFILE_STATUS_REASONS[status]) return LOGFILE_STATUS_REASONS[status];
  }
  if (sources.includes("timestamp-mismatch")) {
    const status =
      typeof summary.timestamp_mismatch_status === "string" ? summary.timestamp_mismatch_status : "";
    if (MISMATCH_STATUS_REASONS[status]) return MISMATCH_STATUS_REASONS[status];
  }
  const kinds = subViewValues(target, "f:signature_kind");
  const selected = Array.isArray(job.options?.kinds)
    ? job.options.kinds.filter((kind): kind is string => typeof kind === "string" && kind !== "")
    : [];
  // An empty selection carves every signature kind.
  if (kinds.length && selected.length && !kinds.some((kind) => selected.includes(kind))) {
    const names = kinds.map((kind) => CARVE_KINDS.find((choice) => choice.id === kind)?.label ?? kind);
    return `카빙에서 이 서명 종류(${names.join(", ")})를 선택하지 않았습니다 — 카빙을 이 종류를 포함해 다시 실행하면 나타납니다`;
  }
  return undefined;
}

/** U-F7: why a node with this count state is hidden by default (undefined = shown). */
export function emptyNodeReason(state: DomainCount): string | undefined {
  if (state.live) return undefined;
  if (state.neverRan) return state.disabledReason ?? NEVER_RAN_REASON;
  if (state.count === 0) return state.disabledReason ?? NO_DATA_REASON;
  if (state.count === UNKNOWN_COUNT && state.disabledReason) return state.disabledReason;
  return undefined;
}

/** Count / dimming of one domain node from `/tree`, the summary counts and the analysis jobs. */
export function domainNodeCount(target: DomainTarget, input: TreeModelInput): DomainCount {
  const tree = input.tree;
  const counts = input.summary?.summary?.counts;
  if (target.analysis) {
    const node = ANALYSIS_NODES.find((n) => n.id === target.analysis);
    const completed = input.analyses?.find(
      (job) => (node?.kinds as string[] | undefined)?.includes(job.kind) && job.status === "completed",
    );
    const last = node ? latestForNode(input.analyses, node) : undefined;
    const status = input.analyses ? (last?.status ?? null) : serverAnalysisState(tree, target.analysis);
    const serverCount = findServerNode(tree, `analysis:${target.analysis}`)?.count;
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
              : (findServerNode(tree, `analysis:${target.analysis}`)?.latest_completed ?? undefined)),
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
  if (target.collection === "registry") {
    // 레지스트리 탐색기: the run's key-tree rows (windows-registry `registry-key-tree-node`).
    if (!tree) return { count: undefined };
    const keys = mergedKindNode(tree, "windows-registry")?.artifact_type_counts?.["registry-key-tree-node"];
    return typeof keys === "number" && keys > 0
      ? { count: keys }
      : { count: 0, disabledReason: NO_REGISTRY_TREE_REASON };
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
      ? known(node.count, true, NO_USER_ACTIVITY_REASON)
      : { count: 0, disabledReason: NO_USER_ACTIVITY_REASON };
  }
  if (target.collection === "installed-programs") {
    // WHY: a flat API-derived artifact grid (`/tree` node `installed-programs`), unlike user-activity's per-category nodes.
    if (!tree) return { count: undefined };
    const node = findServerNode(tree, "installed-programs");
    return node
      ? known(node.count, true, NO_INSTALLED_PROGRAMS_REASON)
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
  if (target.collection === "artifacts") {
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
  "이 처리 작업의 이벤트 로그 출력에는 채널별 건수가 없습니다 — 이벤트 로그를 다시 수집하면 나타납니다";

/** WHY: shown when the run's files output recorded no inventory (docs/rapidtriage-output-schemas.md). */
export const NO_INVENTORY_REASON =
  "이 처리 작업의 파일 출력에는 인벤토리가 없습니다 — 선택한 범주의 후보만 기록되었습니다";

const SKIP_STATUS_LABEL: Record<string, string> = {
  skipped: "제공자 건너뜀",
  "failed-isolated": "제공자 실패",
  failed: "제공자 실패",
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
  return status === "partial" ? `${NO_DATA_REASON} · ${label}(${why})` : `${label}(${why})`;
}

function known(count: number | undefined, loaded: boolean, emptyReason = NO_DATA_REASON): DomainCount {
  if (count === undefined) return { count: undefined };
  return loaded && count === 0 ? { count, disabledReason: emptyReason } : { count };
}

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

/** Sum of per-grade flag counts; undefined when nothing is flagged. */
export function sumFlagCounts(
  list: ReadonlyArray<Partial<Record<Grade, number>> | undefined>,
): Partial<Record<Grade, number>> | undefined {
  const sum: Record<Grade, number> = { A: 0, B: 0, C: 0 };
  for (const counts of list) for (const grade of GRADES) sum[grade] += counts?.[grade] ?? 0;
  return sum.A + sum.B + sum.C > 0 ? sum : undefined;
}

/** "특이사항 A 2 · B 10" of a node's badge (accessible text and tooltip). */
export function flagCountsText(counts: Partial<Record<Grade, number>>): string {
  return `특이사항 ${GRADES.filter((g) => (counts[g] ?? 0) > 0)
    .map((g) => `${g} ${(counts[g] ?? 0).toLocaleString("ko-KR")}`)
    .join(" · ")}`;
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

function domainNodes(input: TreeModelInput): TreeModelNode[] {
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

export interface FlagRuleCount {
  id: string;
  count: number;
  grade?: Grade;
  label?: string;
  status?: string;
}

/** `/tree` 특이사항 summary, normalised from either contract shape (see `treeFlagsSection`). */
export interface FlagsSummary {
  /** Flagged artifact rows. */
  total: number;
  /** Rows per *best* grade (not cumulative). */
  byGrade: Record<Grade, number>;
  rules: FlagRuleCount[];
  policy: Array<{ id: string; label?: string; count: number; note?: string }>;
  /** Flag-set provenance (`source.status`: "joined" / "skipped" / "too_large" …). */
  source?: Record<string, unknown>;
}

function asGrade(value: unknown): Grade | undefined {
  return value === "A" || value === "B" || value === "C" ? value : undefined;
}

/**
 * The run's 특이사항 summary from `/tree`: the `flags` section (`{total, by_grade, by_rule}`) or
 * D1's `flags` group node (`{id: "flags", count, grades, rules: [{id, label, grade, status,
 * count}], source}`) — at the top level or among `nodes`. Undefined when the run has no flag set.
 */
export function treeFlagsSection(tree: RunTree | undefined): FlagsSummary | undefined {
  if (!tree) return undefined;
  const raw = (tree.flags ?? tree.nodes?.find((node) => node.id === "flags")) as
    | Record<string, unknown>
    | undefined;
  if (!raw || typeof raw !== "object") return undefined;
  const source = isObject(raw.source) ? raw.source : undefined;
  // A group node without a flag set (`source.status` skipped / missing) means "not analysed".
  if (source && typeof source.status === "string" && source.status !== "joined") return undefined;
  const gradesRaw = (
    isObject(raw.by_grade) ? raw.by_grade : isObject(raw.grades) ? raw.grades : {}
  ) as Record<string, unknown>;
  const byGrade: Record<Grade, number> = { A: 0, B: 0, C: 0 };
  for (const grade of GRADES) {
    const value = gradesRaw[grade];
    if (typeof value === "number" && value > 0) byGrade[grade] = value;
  }
  const rules: FlagRuleCount[] = [];
  const list = Array.isArray(raw.rules) ? raw.rules : Array.isArray(raw.by_rule) ? raw.by_rule : null;
  if (list) {
    for (const entry of list) {
      if (!isObject(entry) || typeof entry.id !== "string" || typeof entry.count !== "number") continue;
      const grade = asGrade(entry.grade);
      rules.push({
        id: entry.id,
        count: entry.count,
        ...(grade ? { grade } : {}),
        ...(typeof entry.label === "string" && entry.label ? { label: entry.label } : {}),
        ...(typeof entry.status === "string" ? { status: entry.status } : {}),
      });
    }
  } else if (isObject(raw.by_rule)) {
    for (const [id, count] of Object.entries(raw.by_rule)) {
      if (typeof count === "number") rules.push({ id, count });
    }
  }
  const policy = (Array.isArray(raw.policy) ? raw.policy : []).filter(
    (entry): entry is FlagsSummary["policy"][number] =>
      isObject(entry) && typeof entry.id === "string" && typeof entry.count === "number",
  );
  const sum = byGrade.A + byGrade.B + byGrade.C;
  const totalRaw =
    typeof raw.total === "number" ? raw.total : typeof raw.count === "number" ? raw.count : sum;
  return { total: totalRaw, byGrade, rules, policy, ...(source ? { source } : {}) };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export const NO_FLAGS_REASON = "특이사항 분석 결과가 없습니다 — 처리 단계에서 특이사항 분석을 실행하세요";

/** Korean label of a flag row source (`incomplete_sources` entry): kind node label, files, analysis. */
export function flagSourceLabel(tree: RunTree | undefined, source: string): string {
  if (source === "files:candidates") return "파일 후보";
  if (source === "files:inventory") return "전체 파일 목록";
  if (source.startsWith("analysis:")) return `분석 결과(${source.slice("analysis:".length)})`;
  return mergedKindNode(tree, source)?.label ?? source;
}

/**
 * A joined flag set that could not read every source (`flags_join` / `source`: `coverage:
 * "partial"`, `incomplete_sources`, `reason`, `skipped_flags`): the notice the grid, the tree's
 * 특이사항 section and the review panel show. Undefined when the set is complete.
 */
export function flagsPartialNotice(tree: RunTree | undefined): string | undefined {
  if (!tree || !treeFlagsSection(tree)) return undefined;
  const raw = (tree.flags ?? tree.nodes?.find((node) => node.id === "flags")) as
    | Record<string, unknown>
    | undefined;
  const source = raw && isObject(raw.source) ? raw.source : undefined;
  if (!source) return undefined;
  const skipped =
    typeof source.skipped_flags === "number" && source.skipped_flags > 0 ? source.skipped_flags : 0;
  const skippedText = skipped ? ` · 손상된 지표 ${skipped.toLocaleString("ko-KR")}개 제외` : "";
  if (source.coverage !== "partial") return skipped ? `특이사항${skippedText}` : undefined;
  const sources = (Array.isArray(source.incomplete_sources) ? source.incomplete_sources : [])
    .filter((s): s is string => typeof s === "string" && s !== "")
    .map((s) => flagSourceLabel(tree, s));
  const reason = typeof source.reason === "string" && source.reason ? ` — ${source.reason}` : "";
  return `특이사항 분석이 일부 소스를 읽지 못했습니다 (${sources.join(", ") || "소스 미상"})${reason}${skippedText}`;
}

/** Why the run's flags are unusable, per `flags_join` / `source.status` (U-F4 review #8). */
export const FLAGS_STATUS_REASONS: Record<string, string> = {
  no_source: NO_FLAGS_REASON,
  too_large:
    "특이사항 결과 파일이 너무 커서 색인하지 않았습니다(256 MB 초과) — 행·트리에 특이사항을 붙일 수 없습니다",
  skipped: "특이사항 결합을 건너뛰었습니다 — 이 처리 작업의 출력 위치를 읽을 수 없습니다",
};

/**
 * The Korean reason the run has no usable flag set (undefined when it has one): no analysis yet,
 * a result too large to index, a skipped join, or any other status with the server's reason.
 */
export function flagsUnavailableReason(tree: RunTree | undefined): string | undefined {
  if (!tree || treeFlagsSection(tree)) return undefined;
  const raw = (tree.flags ?? tree.nodes?.find((node) => node.id === "flags")) as
    | Record<string, unknown>
    | undefined;
  const source = raw && isObject(raw.source) ? raw.source : undefined;
  const status = typeof source?.status === "string" ? source.status : "no_source";
  const detail = typeof source?.reason === "string" && source.reason ? ` (${source.reason})` : "";
  return (FLAGS_STATUS_REASONS[status] ?? `특이사항 결과를 쓸 수 없습니다 — 상태: ${status}`) + detail;
}
const GRADE_NODE_LABEL: Record<Grade, string> = { A: "A 등급", B: "B 등급 이상", C: "C 등급 이상" };

/** Selection key of a 특이사항 node (the same `targetKey` the routed filters give). */
export function flagSelectKey(target: Pick<DomainRoute, "flags" | "flagGrade">): string {
  return targetKey({ collection: "artifacts", flags: target.flags, flagGrade: target.flagGrade });
}

const PROVISIONAL_NOTE = "검증 필요 지표 — 실제 이미지로 아직 검증되지 않았습니다";

/**
 * 특이사항 section (U-F4): grade nodes ("A 등급", "B 등급 이상", "C 등급 이상" — the grid's
 * `flag_grade=` is "at least", so counts are cumulative) with their rules underneath (`flag=`).
 * Counts are the `/tree` `flags` summary (artifact rows per highest grade / per rule).
 */
export function flagsSectionNode(tree: RunTree | undefined): TreeModelNode {
  const section = treeFlagsSection(tree);
  const root: TreeModelNode = {
    id: "flags",
    label: "특이사항",
    icon: "flag",
    route: { collection: "artifacts" },
    noSelect: true,
    toggleOnly: true,
  };
  if (!section) {
    return tree
      ? {
          ...root,
          toggleOnly: false,
          disabledReason: flagsUnavailableReason(tree) ?? NO_FLAGS_REASON,
          hiddenReason: flagsUnavailableReason(tree) ?? NO_FLAGS_REASON,
        }
      : root;
  }
  // WHY: a rule set that left evidence sources unread cannot say "checked, none"; its zeros carry the partial notice instead.
  const partial = flagsPartialNotice(tree);
  const emptyState = partial ? { note: partial } : { checkedEmpty: true };
  let cumulative = 0;
  const children = GRADES.map<TreeModelNode>((grade) => {
    cumulative += section.byGrade[grade];
    const ruleNodes = section.rules
      .map((entry) => ({ ...entry, grade: entry.grade ?? ruleById(entry.id)?.grade }))
      .filter((entry) => entry.grade === grade)
      .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id))
      .map<TreeModelNode>((entry) => {
        const target: DomainRoute = { collection: "artifacts", flags: [entry.id] };
        const provisional = (entry.status ?? ruleById(entry.id)?.status) === "provisional";
        return {
          id: `flags:rule:${entry.id}`,
          label: entry.label ?? ruleById(entry.id)?.label_ko ?? entry.id,
          count: entry.count,
          route: { collection: "artifacts" },
          target,
          selectKey: flagSelectKey(target),
          ...(entry.count === 0 ? emptyState : {}),
          ...(provisional ? { note: PROVISIONAL_NOTE } : {}),
        };
      });
    const target: DomainRoute = { collection: "artifacts", flagGrade: grade };
    const count = cumulative;
    return {
      id: `flags:grade:${grade}`,
      label: GRADE_NODE_LABEL[grade],
      count,
      route: { collection: "artifacts" },
      target,
      selectKey: flagSelectKey(target),
      ...(ruleNodes.length ? { children: ruleNodes } : {}),
      ...(count === 0 ? emptyState : {}),
    };
  });
  return {
    ...root,
    count: section.total,
    strongCount: true,
    children,
    ...(partial ? { note: partial } : {}),
    ...(section.total === 0 && !partial ? { checkedEmpty: true } : {}),
  };
}

/** Policy-dependent sources with no records (`/tree` `flags.policy`): "부재 ≠ 미발생" notes. */
export function policyAbsences(
  tree: RunTree | undefined,
): Array<{ id: string; label: string; note: string }> {
  return (treeFlagsSection(tree)?.policy ?? [])
    .filter((entry) => entry.count === 0)
    .map((entry) => ({
      id: entry.id,
      label: entry.label ?? entry.id,
      note:
        entry.note ??
        "감사 정책·로그 설정에 따라 기록되지 않았을 수 있습니다 — 부재 ≠ 미발생(이벤트가 없었다는 증거가 아님)",
    }));
}

/** 레지스트리 탐색기 without key-tree rows. */
export const NO_REGISTRY_TREE_REASON =
  "이 처리 작업에는 레지스트리 키 트리 행이 없습니다(레지스트리 하이브 미수집)";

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

// WHY: Question nodes open evidence lists by `buildTreeModel` id: the first `open` candidate with rows is opened, `members` (a domain = its children) are listed under it.
export const TREE_QUESTIONS: ReadonlyArray<{
  id: string;
  label: string;
  icon: IconName;
  open: readonly string[];
  members: readonly string[];
}> = [
  {
    id: "exec",
    label: "실행",
    icon: "play",
    open: ["domain:execution:exec-all"],
    members: ["domain:execution"],
  },
  {
    id: "usb",
    label: "USB·장치",
    icon: "hard-drive",
    open: ["domain:devices:dev-usb-registry", "domain:devices:dev-usb-mounted", "domain:devices:dev-usb"],
    members: [
      "domain:devices:dev-usb-registry",
      "domain:devices:dev-usb-mounted",
      "domain:devices:dev-usb",
      "domain:devices:dev-amcache",
    ],
  },
  {
    id: "logon",
    label: "로그인·계정",
    icon: "user",
    open: ["domain:eventlog:evt-logon", "domain:os:os-accounts", "domain:os:os-linux-sessions"],
    members: [
      "domain:eventlog:evt-logon",
      "domain:os:os-accounts",
      "domain:os:os-profiles",
      "domain:os:os-linux-sessions",
      "domain:os:os-linux-lastlog",
      "domain:devices:dev-rdp",
    ],
  },
  {
    id: "hidden",
    label: "삭제·은닉",
    icon: "trash",
    open: ["domain:filesystem:fs-indx", "domain:registry:reg-recovery", "domain:anti-forensics:af-ads"],
    members: [
      "domain:filesystem:fs-indx",
      "domain:filesystem:fs-timestamp-mismatch-deleted",
      "domain:registry:reg-recovery",
      "domain:filesystem:fs-vss-shadow-copy",
      "domain:anti-forensics",
    ],
  },
  {
    id: "photo",
    label: "사진",
    icon: "image",
    open: ["domain:media:media-images"],
    members: ["domain:media:media-images", "domain:media:media-images-carved"],
  },
  {
    id: "docs",
    label: "문서",
    icon: "file-text",
    open: ["domain:media:media-doc-risk", "docs"],
    members: [
      "domain:media:media-doc-risk",
      "domain:media:media-doc-lock",
      "domain:registry:reg-office-mru",
      "domain:execution:exec-lnk",
      "domain:execution:exec-jumplist-entries",
      "docs",
    ],
  },
  { id: "browser", label: "브라우저", icon: "globe", open: ["domain:web:web-all"], members: ["domain:web"] },
  { id: "time", label: "시간대", icon: "clock", open: ["timeline"], members: [] },
];

export function findTreeNode(nodes: readonly TreeModelNode[], id: string): TreeModelNode | undefined {
  for (const node of nodes) {
    if (node.id === id) return node;
    const hit = node.children ? findTreeNode(node.children, id) : undefined;
    if (hit) return hit;
  }
  return undefined;
}

function cloneShown(node: TreeModelNode, prefix: string): TreeModelNode | undefined {
  if (node.hiddenReason || node.note === NON_EVIDENCE_NOTE) return undefined;
  const children = node.children?.flatMap((child) => cloneShown(child, prefix) ?? []);
  return {
    ...node,
    id: `${prefix}${node.id}`,
    children: children?.length ? children : undefined,
  };
}

// WHY: Examiners ask the same eight questions of every evidence set; a top-level node per question opens its list in one click, while the source domains stay complete one level down.
function questionNodes(pool: readonly TreeModelNode[]): TreeModelNode[] {
  return TREE_QUESTIONS.map((question) => {
    const candidates = question.open.flatMap((id) => findTreeNode(pool, id) ?? []);
    const open =
      candidates.find((node) => typeof node.count === "number" && node.count > 0 && !node.disabledReason) ??
      candidates[0];
    const prefix = `question:${question.id}:`;
    const members = question.members
      .flatMap((id) => {
        const node = findTreeNode(pool, id);
        return node?.toggleOnly ? (node.children ?? []) : node ? [node] : [];
      })
      .filter((node) => node.id !== open?.id)
      .flatMap((node) => cloneShown(node, prefix) ?? []);
    return {
      id: `question:${question.id}`,
      label: question.label,
      icon: question.icon,
      count: open?.count,
      strongCount: true,
      route: open?.route ?? { collection: "artifacts" },
      ...(open?.target ? { target: open.target } : {}),
      ...(open?.selectKey ? { selectKey: open.selectKey } : {}),
      ...(open?.disabledReason ? { disabledReason: open.disabledReason } : {}),
      ...(open?.marker ? { marker: open.marker } : {}),
      ...(open?.dimmed ? { dimmed: true } : {}),
      ...(open?.flagCounts ? { flagCounts: open.flagCounts } : {}),
      note: open ? `누르면 ‘${open.label}’ 목록이 열립니다` : NO_DATA_REASON,
      ...(open ? { opens: open.label } : {}),
      ...(members.length ? { children: members } : {}),
    };
  });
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
