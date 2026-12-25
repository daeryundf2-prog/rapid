import type { GridRow } from "../../contracts/collection";
import { citedPath } from "../../state/evidenceView";
import { useTimezone } from "../../state/hooks";
import { rowTimeZone } from "../../utils/evidenceZone";
import { formatGridTime } from "../../utils/time";
import { REVIEW_LABELS } from "../grid/columns/common";
import { hasVerdict } from "../grid/columns/review";
import { formatCount } from "../grid/gridUtils";
import { FILE_TIME_QUALIFIER } from "../review/ReviewBoardCells";

/** "2026-10-18 08:02:48 KST", with "파일 수정" for a file copy's mtime; "사건 시각 없음" when none. */
function eventTimeText(row: GridRow, tz: string): string {
  if (!row.timestamp) return "사건 시각 없음";
  const text = formatGridTime(row.timestamp, tz, rowTimeZone(row));
  return row.fields.timeKind === "file-mtime" ? `${text} (${FILE_TIME_QUALIFIER})` : text;
}

/** Preview rows shown at once; the export carries every included item. */
const PREVIEW_LIMIT = 200;

export function ReportPreview({
  rows,
  capNotice,
}: {
  rows: readonly GridRow[];
  capNotice: string | undefined;
}) {
  const { timezone } = useTimezone();
  return (
    <>
      <table
        className="data-table report-preview"
        aria-label="보고서에 들어갈 항목"
        data-testid="report-preview"
      >
        <thead>
          <tr>
            <th scope="col">판정</th>
            <th scope="col">대상</th>
            <th scope="col">사건 시각</th>
            <th scope="col">메모</th>
            <th scope="col">출처 경로</th>
          </tr>
        </thead>
        <tbody>
          {rows.slice(0, PREVIEW_LIMIT).map((row) => (
            <tr key={row.rowKey}>
              <td data-label="판정">
                {/* The stored verdict, as the report's 검토 상태 says it (every row here is 보고서 포함). */}
                {row.reviewStatus && hasVerdict(row) ? REVIEW_LABELS[row.reviewStatus] : "판정 없음"}
              </td>
              <td data-label="대상" className="report-preview-target">
                {row.title}
              </td>
              <td data-label="사건 시각">{eventTimeText(row, timezone)}</td>
              <td data-label="메모">{String(row.fields.note ?? "") || "메모 없음"}</td>
              <td data-label="출처 경로" className="report-preview-path">
                {row.sourcePath ? citedPath(row.sourcePath) : "경로 없음"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length > PREVIEW_LIMIT ? (
        <p className="analysis-desc">
          처음 {formatCount(PREVIEW_LIMIT)}건만 보입니다.{" "}
          {capNotice ? `${capNotice}.` : `내보낸 파일에는 ${formatCount(rows.length)}건이 모두 들어갑니다.`}
        </p>
      ) : null}
    </>
  );
}
