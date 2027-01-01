import { ErrorState } from "../views/ViewState";
import { formatCount } from "./gridUtils";

export function GridNotices({
  sortStatus,
  statusLines,
  fold,
  flagNotices,
  narrowedColumns,
  onShowColumns,
  reviewMapError,
  onRetryReviewMap,
}: {
  sortStatus: { text: string; progress: number | undefined } | undefined;
  statusLines: { id: string; text: string }[];
  fold: { count: number | null; onToggle: () => void } | undefined;
  /** WHY: evidence: `label` names a source without records, which may never have been switched on. */
  flagNotices: { id: string; label?: string; text: string }[];
  narrowedColumns: readonly string[];
  onShowColumns: () => void;
  reviewMapError: Error | null;
  onRetryReviewMap: () => void;
}) {
  const told = flagNotices.filter((notice) => !notice.label);
  const absent = flagNotices.filter((notice) => notice.label);
  return (
    <>
      {sortStatus ? (
        <p className="grid-sortstatus" data-testid="grid-sort-status" hidden={!sortStatus.text}>
          {sortStatus.text}
          {typeof sortStatus.progress === "number" ? (
            <progress aria-label="전체 정렬 인덱스 생성 진행률" value={sortStatus.progress} max={1} />
          ) : null}
        </p>
      ) : null}

      {fold ? (
        <p className="grid-sortstatus" data-testid="docs-fold">
          {fold.count === null
            ? "Windows와 프로그램의 문서도 함께 보고 있습니다. "
            : `Windows와 프로그램의 문서 ${formatCount(fold.count)}건은 접어 두었습니다. 검색에는 나옵니다. `}
          <button
            type="button"
            className="button"
            aria-expanded={fold.count === null}
            onClick={fold.onToggle}
          >
            {fold.count === null ? "접기" : "펼치기"}
          </button>
        </p>
      ) : null}

      {statusLines.map((line) => (
        <p key={line.id} className="grid-sortstatus" data-testid={`grid-${line.id}-status`}>
          {line.text}
        </p>
      ))}

      {narrowedColumns.length > 0 ? (
        <p className="grid-sortstatus" data-testid="grid-narrowed-columns" title={narrowedColumns.join(", ")}>
          폭이 좁아 {narrowedColumns.length}개 열 숨김 ·{" "}
          <button type="button" className="view-link" onClick={onShowColumns}>
            보이기
          </button>
        </p>
      ) : null}

      {told.map((notice) => (
        <p key={notice.id} className="flag-grid-notice" role="note" data-testid={`grid-flag-${notice.id}`}>
          {notice.text}
        </p>
      ))}
      {absent.length ? (
        <details className="flag-grid-notice" data-testid="grid-absent">
          <summary>
            기록이 없는 원본 {absent.length}가지: {absent.map((notice) => notice.label).join(", ")}. 없다고
            일어나지 않은 것은 아닙니다.
          </summary>
          {absent.map((notice) => (
            <p key={notice.id} data-testid={`grid-flag-${notice.id}`}>
              {notice.text}
            </p>
          ))}
        </details>
      ) : null}

      {reviewMapError ? (
        <ErrorState
          banner
          testId="grid-review-map-error"
          message={`검토 판정 상태를 불러오지 못했습니다. 판정 표시가 비어 있을 수 있습니다. (${reviewMapError.message})`}
          onRetry={onRetryReviewMap}
        />
      ) : null}
    </>
  );
}
