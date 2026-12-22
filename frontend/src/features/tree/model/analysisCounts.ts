import type { AnalysisState, AnalysisStatus } from "../../../api/analyses";
import type { RunTree } from "../../../api/runs";
import { CARVE_KINDS } from "../../analysis/analysisForm";
import type { DomainTarget } from "../domains/targets";
import { findServerNode } from "./serverTree";

const ANALYSIS_STATUSES: readonly AnalysisStatus[] = [
  "queued",
  "running",
  "completed",
  "failed",
  "cancelled",
];

/** Newest job state of an analysis node from the server tree (`analysis:<node>`), null = never ran. */
export function serverAnalysisState(tree: RunTree | undefined, nodeId: string): AnalysisStatus | null {
  const state = findServerNode(tree, `analysis:${nodeId}`)?.state;
  const status = state && typeof state === "object" ? state.status : undefined;
  return status && (ANALYSIS_STATUSES as readonly string[]).includes(status)
    ? (status as AnalysisStatus)
    : null;
}

/** Count of a node whose number the server tree cannot give yet (P4 adds them). */
export const UNKNOWN_COUNT = "—";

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

const MISMATCH_SOURCES: ReadonlySet<string> = new Set(["timestamp-mismatch", "timestamp-mismatch-system"]);

export const MISMATCH_NOT_SPLIT_REASON =
  "이 분석은 운영체제·프로그램 폴더를 나누기 전에 만들었습니다. 해당 행은 '타임스탬프 불일치'에 함께 있으며, NTFS 메타 분석을 다시 실행하면 나뉩니다";

/** ntfs-meta extraction targets (`summary.skipped[].target`) each row source is parsed from. */
const SOURCE_EXTRACTION_TARGETS: Readonly<Record<string, readonly string[]>> = {
  mft: ["mft"],
  usn: ["usn_journal"],
  "timestamp-mismatch": ["mft"],
  "timestamp-mismatch-system": ["mft"],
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
  if (sources.some((source) => MISMATCH_SOURCES.has(source))) {
    const status =
      typeof summary.timestamp_mismatch_status === "string" ? summary.timestamp_mismatch_status : "";
    if (MISMATCH_STATUS_REASONS[status]) return MISMATCH_STATUS_REASONS[status];
    if (
      status === "parsed" &&
      sources.includes("timestamp-mismatch-system") &&
      summary.timestamp_mismatch_system_count === undefined
    ) {
      return MISMATCH_NOT_SPLIT_REASON;
    }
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
