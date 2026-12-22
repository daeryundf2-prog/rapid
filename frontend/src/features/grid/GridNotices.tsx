import { ErrorState } from "../views/ViewState";

/** Lines between the toolbar and the table: server sort, filter / join status, 특이사항 and review-map notices. */
export function GridNotices({
  sortStatus,
  statusLines,
  flagNotices,
  reviewMapError,
  onRetryReviewMap,
}: {
  /** Server-sorted lists only; `progress` while the sort index builds. */
  sortStatus: { text: string; progress: number | undefined } | undefined;
  statusLines: { id: string; text: string }[];
  flagNotices: { id: string; text: string }[];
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

      {flagNotices.map((notice) => (
        <p key={notice.id} className="flag-grid-notice" role="note" data-testid={`grid-flag-${notice.id}`}>
          {notice.text}
        </p>
      ))}

      {reviewMapError ? (
        <div className="grid-review-error" data-testid="grid-review-map-error">
          <ErrorState
            message={`검토 판정 상태를 불러오지 못했습니다. 판정 표시가 비어 있을 수 있습니다. (${reviewMapError.message})`}
            onRetry={onRetryReviewMap}
          />
        </div>
      ) : null}
    </>
  );
}
