import type { GridRow } from "../../contracts/collection";
import { FirstLook } from "../dashboard/FirstLook";
import type { ColumnSpec } from "./types";
import "./ReportStrip.css";

export function ReportStrip({
  runId,
  columns,
  focused,
  selectedRow,
  selection,
  reason,
  toggle,
  download,
  filters,
}: {
  runId: string;
  columns: ColumnSpec[];
  focused?: GridRow;
  selectedRow?: GridRow;
  selection: number;
  reason: string;
  toggle: () => void;
  download: () => void;
  filters: number;
}) {
  const active = columns.length > 0;
  const preview = selectedRow ?? focused;
  const reasonText = preview ? columns.find((c) => c.id === "report:review")?.value(preview) : null;
  return (
    <section className="report-strip" aria-label="보고서 초안">
      {active && <FirstLook runId={runId} compact />}
      <div className="report-actions">
        <button
          className="grid-btn"
          type="button"
          data-testid="report-toggle"
          aria-pressed={active}
          onClick={toggle}
        >
          {active ? "원시 목록 보기" : "보고서용 보기"}
        </button>
        {active && (
          <>
            <button
              className="button primary"
              data-testid="report-download"
              type="button"
              disabled={!!reason}
              onClick={download}
            >
              선택 {selection}행 · 초안 CSV
            </button>
            <span>{reason || "화면의 보고서 열과 같은 순서 · 원문 대조 필요"}</span>
            {filters > 0 && <span>열 필터 {filters}개 적용 중 · 원시 목록에서 변경</span>}
          </>
        )}
      </div>
      {active && preview && (
        <details className="report-detail" key={selectedRow?.rowKey} open={!!selectedRow}>
          <summary>
            {selectedRow ? "선택한 행" : "현재 행"} ·{" "}
            {reasonText === "미확인" ? "검토 근거 미확인" : reasonText} · 전체 칸 보기
          </summary>
          <dl>
            {columns.map((c) => (
              <div key={c.id}>
                <dt>{c.header}</dt>
                <dd>{c.value(preview)}</dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </section>
  );
}
