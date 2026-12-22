import { ErrorState } from "../views/ViewState";

export function GridNotices({
  sortStatus,
  statusLines,
  flagNotices,
  reviewMapError,
  onRetryReviewMap,
}: {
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
