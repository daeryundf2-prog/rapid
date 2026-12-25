import type { AnalysisState } from "../../api/analyses";
import { INDICATOR_KIND_LABELS } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { formatCount } from "../grid/gridUtils";

const KIND_FILTER = "f:indicator_kind";

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function texts(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

export function CrossCaseSummary({ job }: { job: AnalysisState }) {
  const columns = useFilterStore((s) => s.filters.columns);
  const patchFilters = useFilterStore((s) => s.patchFilters);
  if (job.kind !== "cross-case" || job.status !== "completed") return null;
  if (!job.summary?.shared_contacts_coverage) {
    return (
      <p className="analysis-desc" data-testid="cross-case-summary">
        이 결과에는 전화번호와 주소 비교가 없습니다. 다시 실행하면 함께 비교합니다.
      </p>
    );
  }
  const coverage = record(job.summary.shared_contacts_coverage);
  const counts = record(job.summary.indicator_counts);
  const kinds = Object.keys(INDICATOR_KIND_LABELS).filter((kind) => Number(counts[kind]) > 0);
  const selected = columns.find((filter) => filter.col === KIND_FILTER)?.value ?? "";
  const show = (kind: string) =>
    patchFilters({
      columns: [
        ...columns.filter((filter) => filter.col !== KIND_FILTER),
        ...(kind ? [{ col: KIND_FILTER, op: ":" as const, value: kind }] : []),
      ],
    });
  const scopes = (Array.isArray(coverage.scopes) ? coverage.scopes : []).map(record);
  const cases = scopes.filter((item) => item.note);
  const masked = scopes.reduce((sum, item) => sum + (Number(item.masked_value_count) || 0), 0);
  const total = Number(coverage.shared_value_total) || 0;
  const listed = Number(job.summary.shared_contact_count) || 0;
  return (
    <div className="cross-case-summary" data-testid="cross-case-summary">
      <p className="analysis-desc">
        전화번호, 메일 주소, 우편 주소: {String(coverage.note ?? "")}
        {total > listed ? ` 전체 ${formatCount(total)}건 가운데 ${formatCount(listed)}건만 적었습니다.` : ""}
      </p>
      {kinds.length ? (
        <fieldset className="segmented" aria-label="지표 종류">
          {["", ...kinds].map((kind) => (
            <button key={kind} type="button" aria-pressed={selected === kind} onClick={() => show(kind)}>
              {kind ? `${INDICATOR_KIND_LABELS[kind]} ${formatCount(Number(counts[kind]))}` : "전체"}
            </button>
          ))}
        </fieldset>
      ) : null}
      {masked > 0 ? (
        <p className="analysis-desc">가려서 저장된 값은 비교하지 않습니다: {formatCount(masked)}개</p>
      ) : null}
      {cases.map((item) => (
        <p key={String(item.scope)} className="analysis-desc">
          {String(item.scope)}: {String(item.note)}
        </p>
      ))}
      <details className="analysis-desc">
        <summary>비교하지 않은 것</summary>
        <ul>
          {texts(coverage.not_compared).map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      </details>
    </div>
  );
}
