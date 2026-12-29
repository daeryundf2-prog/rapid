import labels from "../../../rapidtriage/core/timeline/time_kinds.json";

/** WHY: timestamp: the report names the times of the same rows (`timestamp_kind`), so both read one list. */
export const TIMESTAMP_KIND_LABELS: Readonly<Record<string, string>> = labels;

/** WHY: timestamp: Prefetch numbers its run times from the last one, so "run-1" is not the first run of the program. */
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
