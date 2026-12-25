import { ErrorState } from "../views/ViewState";

export function GridNotices({
  sortStatus,
  statusLines,
  flagNotices,
  narrowedColumns,
  onShowColumns,
  reviewMapError,
  onRetryReviewMap,
}: {
  sortStatus: { text: string; progress: number | undefined } | undefined;
  statusLines: { id: string; text: string }[];
  flagNotices: { id: string; text: string }[];
  narrowedColumns: readonly string[];
  onShowColumns: () => void;
  reviewMapError: Error | null;
  onRetryReviewMap: () => void;
}) {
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

      {flagNotices.map((notice) => (
        <p key={notice.id} className="flag-grid-notice" role="note" data-testid={`grid-flag-${notice.id}`}>
          {notice.text}
        </p>
      ))}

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
