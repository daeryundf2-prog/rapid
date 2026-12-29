import { FILES_INVENTORY } from "../../../api/collections";
import type { RunTree } from "../../../api/runs";
import { GRADES, type Grade, ruleById } from "../../flags/catalog";
import { targetKey } from "../domains";
import { mergedKindNode } from "./serverTree";
import type { DomainRoute, TreeModelNode } from "./types";

/** "특이사항 A 2 · B 10" of a node's badge (accessible text and tooltip). */
export function flagCountsText(counts: Partial<Record<Grade, number>>): string {
  return `특이사항 ${GRADES.filter((g) => (counts[g] ?? 0) > 0)
    .map((g) => `${g} ${(counts[g] ?? 0).toLocaleString("ko-KR")}`)
    .join(" · ")}`;
}

export interface FlagRuleCount {
  id: string;
  count: number;
  grade?: Grade;
  label?: string;
  status?: string;
  /** WHY: evidence: flagged rows per list that shows them (`artifacts`, a file list, `analysis`); no list holds all. */
  rows: Record<string, number>;
}

/** `/tree` 특이사항 summary, normalised from either contract shape (see `treeFlagsSection`). */
export interface FlagsSummary {
  /** Flagged artifact rows. */
  total: number;
  /** Rows per *best* grade (not cumulative). */
  byGrade: Record<Grade, number>;
  fileGrades: Array<{ list: FileFlagList; byGrade: Record<Grade, number> }>;
  rules: FlagRuleCount[];
  policy: Array<{ id: string; label?: string; count: number; note?: string }>;
  /** WHY: rules without evidence input; undefined when the flag set does not record them. */
  notEvaluated?: Array<{ id: string; label: string; reason: string }>;
  /** WHY: timestamps whose zone the evidence leaves open and that may lie in the incident window; no flag rests on them. */
  zoneUndetermined?: number;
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
  const lists = isObject(raw.by_grade_list) ? raw.by_grade_list : undefined;
  const byGrade = gradeCounts(lists ? lists.artifacts : gradesRaw);
  const fileGrades = FILE_FLAG_LISTS.filter((list) => isObject(lists?.[list])).map((list) => ({
    list,
    byGrade: gradeCounts(lists?.[list]),
  }));
  const rules: FlagRuleCount[] = [];
  const list = Array.isArray(raw.rules) ? raw.rules : Array.isArray(raw.by_rule) ? raw.by_rule : null;
  if (list) {
    for (const entry of list) {
      if (!isObject(entry) || typeof entry.id !== "string" || typeof entry.count !== "number") continue;
      const grade = asGrade(entry.grade);
      rules.push({
        id: entry.id,
        count: entry.count,
        rows: isObject(entry.rows) ? (entry.rows as Record<string, number>) : { artifacts: entry.count },
        ...(grade ? { grade } : {}),
        ...(typeof entry.label === "string" && entry.label ? { label: entry.label } : {}),
        ...(typeof entry.status === "string" ? { status: entry.status } : {}),
      });
    }
  } else if (isObject(raw.by_rule)) {
    for (const [id, count] of Object.entries(raw.by_rule)) {
      if (typeof count === "number") rules.push({ id, count, rows: { artifacts: count } });
    }
  }
  const policy = (Array.isArray(raw.policy) ? raw.policy : []).filter(
    (entry): entry is FlagsSummary["policy"][number] =>
      isObject(entry) && typeof entry.id === "string" && typeof entry.count === "number",
  );
  const notEvaluated = Array.isArray(raw.not_evaluated)
    ? raw.not_evaluated.flatMap((entry) =>
        isObject(entry) && typeof entry.id === "string"
          ? [
              {
                id: entry.id,
                label: String(entry.label || (ruleById(entry.id)?.label_ko ?? entry.id)),
                reason: String(entry.reason_ko || entry.reason || ""),
              },
            ]
          : [],
      )
    : undefined;
  const sum = byGrade.A + byGrade.B + byGrade.C;
  const totalRaw =
    typeof raw.total === "number" ? raw.total : typeof raw.count === "number" ? raw.count : sum;
  return {
    total: totalRaw,
    byGrade,
    fileGrades,
    rules,
    policy,
    ...(notEvaluated ? { notEvaluated } : {}),
    ...(typeof raw.zone_undetermined_times === "number" && raw.zone_undetermined_times > 0
      ? { zoneUndetermined: raw.zone_undetermined_times }
      : {}),
    ...(source ? { source } : {}),
  };
}

function gradeCounts(value: unknown): Record<Grade, number> {
  const counts: Record<Grade, number> = { A: 0, B: 0, C: 0 };
  for (const grade of GRADES) {
    const number = isObject(value) ? value[grade] : undefined;
    if (typeof number === "number" && number > 0) counts[grade] = number;
  }
  return counts;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export const NO_FLAGS_REASON = "특이사항 분석 결과가 없습니다. 처리 단계에서 특이사항 분석을 실행하세요";

/** Korean label of a flag row source (`incomplete_sources` entry): kind node label, files, analysis. */
export function flagSourceLabel(tree: RunTree | undefined, source: string): string {
  if (source === "files:candidates") return "파일 후보";
  if (source === "files:inventory") return "후보 외 파일 목록";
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
  const reason = typeof source.reason === "string" && source.reason ? `: ${source.reason}` : "";
  return `특이사항 분석이 일부 소스를 읽지 못했습니다 (${sources.join(", ") || "소스 미상"})${reason}${skippedText}`;
}

/** Why the run's flags are unusable, per `flags_join` / `source.status` (U-F4 review #8). */
export const FLAGS_STATUS_REASONS: Record<string, string> = {
  no_source: NO_FLAGS_REASON,
  too_large:
    "특이사항 결과 파일이 너무 커서 색인하지 않았습니다(256 MB 초과): 행·트리에 특이사항을 붙일 수 없습니다",
  skipped: "특이사항 결합을 건너뛰었습니다. 이 처리 작업의 출력 위치를 읽을 수 없습니다",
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
  return (FLAGS_STATUS_REASONS[status] ?? `특이사항 결과를 쓸 수 없습니다. 상태: ${status}`) + detail;
}
const GRADE_NODE_LABEL: Record<Grade, string> = { A: "A 등급", B: "B 등급 이상", C: "C 등급 이상" };

export const FILE_FLAG_LISTS = ["files:candidates", "files:inventory"] as const;
export type FileFlagList = (typeof FILE_FLAG_LISTS)[number];
export const FILE_LIST_LABEL: Record<FileFlagList, string> = {
  "files:candidates": "분석 후보 파일",
  "files:inventory": "후보 외 파일",
};

/** WHY: evidence: the list that holds the counted rows; the artifact list never shows a flagged file. */
export function flagTarget(
  list: "artifacts" | FileFlagList,
  filter: Pick<DomainRoute, "flags" | "flagGrade">,
) {
  const target: DomainRoute =
    list === "artifacts"
      ? { collection: "artifacts", ...filter }
      : {
          collection: "files",
          ...(list === "files:inventory" ? { category: FILES_INVENTORY } : {}),
          ...filter,
        };
  return {
    route: { collection: target.collection, ...(target.category ? { category: target.category } : {}) },
    target,
    selectKey: targetKey(target),
  };
}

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
  let cumulative = 0;
  const children = GRADES.map<TreeModelNode>((grade) => {
    cumulative += section.byGrade[grade];
    const ruleNodes = section.rules
      .map((entry) => ({ ...entry, grade: entry.grade ?? ruleById(entry.id)?.grade }))
      .filter((entry) => entry.grade === grade)
      .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id))
      .flatMap<TreeModelNode>((entry) => {
        const provisional = (entry.status ?? ruleById(entry.id)?.status) === "provisional";
        const held = (["artifacts", ...FILE_FLAG_LISTS] as const).filter((list) => entry.rows[list]);
        return (held.length ? held : (["artifacts"] as const)).map((list) => ({
          id: `flags:rule:${entry.id}${list === "artifacts" ? "" : `:${list}`}`,
          label: `${entry.label ?? ruleById(entry.id)?.label_ko ?? entry.id}${list === "artifacts" ? "" : ` (${FILE_LIST_LABEL[list]})`}`,
          count: entry.rows[list] ?? 0,
          ...flagTarget(list, { flags: [entry.id] }),
          ...(provisional ? { note: "검증 필요 지표: 실제 이미지로 아직 검증되지 않았습니다" } : {}),
          ...(entry.rows[list] ? {} : { checkedEmpty: true }),
        }));
      });
    const count = cumulative;
    return {
      id: `flags:grade:${grade}`,
      label: GRADE_NODE_LABEL[grade],
      count,
      ...flagTarget("artifacts", { flagGrade: grade }),
      ...(ruleNodes.length ? { children: ruleNodes } : {}),
      ...(count === 0 && !ruleNodes.some((node) => Number(node.count) > 0) ? { checkedEmpty: true } : {}),
    };
  });
  for (const { list, byGrade } of section.fileGrades) {
    children.push({
      id: `flags:grade:C:${list}`,
      label: `${GRADE_NODE_LABEL.C} (${FILE_LIST_LABEL[list]})`,
      count: byGrade.A + byGrade.B + byGrade.C,
      ...flagTarget(list, { flagGrade: "C" }),
    });
  }
  if (section.notEvaluated?.length) children.push(notEvaluatedNode(section.notEvaluated));
  return {
    ...root,
    count: section.total,
    strongCount: true,
    children,
    ...(flagsPartialNotice(tree) ? { note: flagsPartialNotice(tree) } : {}),
    ...(section.total === 0 ? { checkedEmpty: true } : {}),
  };
}

/** WHY: a rule without evidence input has no result; it is not "checked, nothing found". */
function notEvaluatedNode(entries: NonNullable<FlagsSummary["notEvaluated"]>): TreeModelNode {
  return {
    id: "flags:not-evaluated",
    label: "판정하지 않은 지표",
    count: entries.length,
    route: { collection: "artifacts" },
    noSelect: true,
    toggleOnly: true,
    note: "이 처리 결과에 판정할 입력이 없는 지표입니다. 해당 없음이 아니라 확인하지 않은 것입니다.",
    children: entries.map((entry) => ({
      id: `flags:not-evaluated:${entry.id}`,
      label: entry.label,
      route: { collection: "artifacts" },
      noSelect: true,
      disabledReason: `판정하지 않음: ${entry.reason}`,
    })),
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
        "감사 정책·로그 설정에 따라 기록되지 않았을 수 있습니다. 부재 ≠ 미발생(이벤트가 없었다는 증거가 아님)",
    }));
}
