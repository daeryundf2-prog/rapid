import { DisabledReason } from "../../../a11y";
import { findSentence, useWholeFileFind } from "../wholeFileFind";
import { highlight, keywordPattern } from "./Highlight";

export interface WholeFileSource {
  runId: string;
  path: string;
  scope: "파일 전체" | "추출 본문 전체";
  onOpenHex?: (offset: number, length?: number) => void;
}

export function WholeFileFindPanel({ source, query }: { source: WholeFileSource; query: string }) {
  const { find, start, stop, resume } = useWholeFileFind(source);
  const keyword = query.trim();
  const { onOpenHex } = source;
  const running = find?.status === "running";
  const resumable =
    find && (find.status === "paused" || find.status === "cancelled" || find.status === "error");
  const firstUndecodable = find?.firstUndecodable;
  return (
    <section className="viewer-find-all" aria-label={`${source.scope}에서 찾기`}>
      <div className="viewer-find-all-bar">
        {running ? (
          <button type="button" className="viewer-button" data-testid="find-all-cancel" onClick={stop}>
            찾기 취소
          </button>
        ) : (
          <DisabledReason reason={keyword ? undefined : "본문에서 찾기에 검색어를 입력하세요."}>
            <button
              type="button"
              className="viewer-button"
              data-testid="find-all-start"
              onClick={() => keyword && start(keyword)}
            >
              {source.scope}에서 찾기
            </button>
          </DisabledReason>
        )}
        {resumable ? (
          <button
            type="button"
            className="viewer-button"
            data-testid="find-all-resume"
            onClick={() => void resume(find)}
          >
            계속 찾기
          </button>
        ) : null}
        {running ? (
          <progress aria-label="파일 검색 진행률" value={find.searchedBytes} max={find.size || 1} />
        ) : null}
        {find ? <span data-testid="find-all-status">{findSentence(find, source.scope)}</span> : null}
      </div>
      {find?.guessed && find.encodings.length ? (
        <p className="viewer-note" data-testid="find-all-encoding">
          파일에 인코딩 표시가 없어 {find.encodings.join(", ").toUpperCase()}로 추정해 읽었습니다. 실제
          인코딩이 다르면 일치를 놓칠 수 있습니다.
        </p>
      ) : null}
      {find?.undecodableBytes ? (
        <p className="viewer-note" data-testid="find-all-undecodable">
          글자로 읽지 못한 바이트가 {find.undecodableBytes.toLocaleString("ko-KR")}개 있어 그 안의 일치는 찾지
          못했을 수 있습니다.{" "}
          {onOpenHex && firstUndecodable != null ? (
            <button type="button" className="viewer-button" onClick={() => onOpenHex(firstUndecodable)}>
              첫 위치를 헥스로 열기
            </button>
          ) : (
            "헥스 탭에서 확인하세요."
          )}
        </p>
      ) : null}
      {find?.hits.length ? (
        <ol
          className="viewer-find-hits"
          aria-label={`‘${find.keyword}’ 일치 목록`}
          data-testid="find-all-hits"
        >
          {find.hits.map((hit, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: hits are only appended
            <li key={index}>
              {hit.offset_hex && onOpenHex ? (
                <button
                  type="button"
                  className="viewer-button mono"
                  title="헥스 보기에서 이 위치를 강조해 엽니다."
                  onClick={() => onOpenHex(hit.offset, hit.byte_length)}
                >
                  0x{hit.offset.toString(16).toUpperCase()}
                </button>
              ) : (
                <span className="mono">{hit.line}줄</span>
              )}
              <span>{highlight(hit.snippet, keywordPattern([find.keyword]))}</span>
            </li>
          ))}
        </ol>
      ) : null}
    </section>
  );
}
