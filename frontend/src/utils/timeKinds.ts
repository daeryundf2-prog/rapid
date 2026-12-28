import labels from "../../../rapidtriage/core/timeline/time_kinds.json";

/**
 * Korean names of timestamp kinds (`timestamp_kind` / `timestamp_label` / timeline labels).
 * WHY: timestamp: the report names the times of the same rows, so both read one list.
 */
export const TIMESTAMP_KIND_LABELS: Readonly<Record<string, string>> = labels;

/**
 * Korean label of a time kind. Numbered run times ("run-3", Prefetch's 8 slots) read
 * "최근 3번째 실행" (run-1 is the last one); other numbered kinds "<label> N"; unknown kinds are returned as written.
 */
export function timestampKindLabel(kind: string): string {
  if (!kind) return "";
  const direct = TIMESTAMP_KIND_LABELS[kind] ?? TIMESTAMP_KIND_LABELS[kind.replace(/_/g, "-")];
  if (direct) return direct;
  const numbered = /^(.*)-(\d+)$/.exec(kind);
  if (numbered?.[1] && TIMESTAMP_KIND_LABELS[numbered[1]]) {
    return numbered[1] === "run"
      ? `최근 ${numbered[2]}번째 실행`
      : `${TIMESTAMP_KIND_LABELS[numbered[1]]} ${numbered[2]}`;
  }
  return kind;
}
