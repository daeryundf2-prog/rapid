import { useEffect, useMemo, useRef, useState } from "react";
import { announce } from "../../../a11y/announcer";
import { fetchSourceText, type SourcePreview, type SourceText } from "../../../api/viewer";
import { Icon } from "../../../icons";
import { bytesLabel } from "../fieldFormat";
import { isTextPrefixPreview } from "../modes";
import { viewerSession } from "../session";
import { errorText, useAsync } from "../useAsync";
import { ViewerSkeleton } from "../ViewerSkeleton";
import { findKey } from "../wholeFileFind";
import { DocumentPane, hasPane, PaneBelow } from "./DocumentPane";
import { countHits, findPattern, highlightFound, keywordPattern } from "./Highlight";
import { RedactionNote } from "./RedactionNote";
import { WholeFileFindPanel, type WholeFileSource } from "./WholeFileFindPanel";

/** What the text views read past the preview: the server's source-text cap (SOURCE_TEXT_MAX_BYTES). */
export const FULL_TEXT_MAX_BYTES = 2 * 1024 * 1024;
export const LINE_WINDOW = 2000;

interface TextLinesProps {
  text: string;
  terms: string[];
  label: string;
  partial?: boolean;
  wholeFile?: WholeFileSource;
  note?: string;
}

function lineOfFindMatch(before: readonly number[], place: number): number {
  let low = 0;
  let high = before.length - 1;
  while (low < high) {
    const middle = (low + high + 1) >> 1;
    if ((before[middle] ?? 0) <= place) low = middle;
    else high = middle - 1;
  }
  return low;
}

/** Line-numbered text with windowed rendering ("더 보기" adds LINE_WINDOW lines). */
export function TextLines({ text, terms, label, partial = false, wholeFile, note }: TextLinesProps) {
  const lines = useMemo(() => text.split(/\r?\n/), [text]);
  const pattern = useMemo(() => keywordPattern(terms), [terms]);
  const [shown, setShown] = useState(LINE_WINDOW);
  const [query, setQuery] = useState(() => {
    const last = viewerSession().find;
    return partial && wholeFile && last?.key === findKey(wholeFile) ? last.keyword : "";
  });
  const [current, setCurrent] = useState(0);
  const linesRef = useRef<HTMLPreElement | null>(null);
  const find = useMemo(() => findPattern(query), [query]);
  const found = useMemo(() => {
    const before: number[] = [];
    let total = 0;
    for (const line of lines) {
      before.push(total);
      total += countHits(line, find);
    }
    return { before, total };
  }, [lines, find]);
  const matchLine = found.total ? lineOfFindMatch(found.before, current) : -1;
  const limit = Math.max(shown, Math.ceil((matchLine + 1) / LINE_WINDOW) * LINE_WINDOW);
  const visible = lines.slice(0, limit);
  const digits = String(lines.length).length;
  const hits = useMemo(() => countHits(text, pattern), [text, pattern]);
  const step = (direction: 1 | -1) => {
    if (!found.total) return;
    const next = (current + direction + found.total) % found.total;
    setCurrent(next);
    announce(`일치 ${found.total}건 중 ${next + 1}번째`);
  };
  useEffect(() => {
    if (matchLine < 0) return;
    linesRef.current?.querySelector(`[data-find="${current}"]`)?.scrollIntoView({ block: "center" });
  }, [current, matchLine]);
  return (
    <div className="viewer-text">
      <search className="viewer-find-bar">
        {note ? <span className="viewer-note">{note}</span> : null}
        <label>
          <input
            type="search"
            data-testid="text-find"
            aria-label="본문에서 찾기"
            value={query}
            placeholder="본문에서 찾기"
            title="Enter 다음 · Shift+Enter 이전"
            onChange={(event) => {
              setQuery(event.target.value);
              setCurrent(0);
            }}
            onKeyDown={(event) => {
              if (event.key === "Enter") step(event.shiftKey ? -1 : 1);
              else if (event.key === "Escape" && query) {
                setQuery("");
                setCurrent(0);
              } else return;
              event.preventDefault();
              event.stopPropagation();
            }}
          />
        </label>
        <span
          className="viewer-find-count"
          data-testid="text-find-count"
          title={!query && pattern ? `검색어: ${terms.join(", ")}` : undefined}
        >
          {query
            ? found.total
              ? `${(current + 1).toLocaleString("ko-KR")} / ${found.total.toLocaleString("ko-KR")}${partial ? " (표시한 부분)" : ""}`
              : partial
                ? "표시한 부분에는 없음"
                : "일치 없음"
            : pattern
              ? `검색어 ${hits.toLocaleString("ko-KR")}건`
              : ""}
          {!query && pattern ? <span className="visually-hidden"> ({terms.join(", ")})</span> : null}
        </span>
        <button
          type="button"
          className="icon-btn sm"
          data-testid="text-find-prev"
          aria-label="이전 일치"
          title="이전 일치 (Shift+Enter)"
          disabled={!found.total}
          onClick={() => step(-1)}
        >
          <Icon name="chevron-up" />
        </button>
        <button
          type="button"
          className="icon-btn sm"
          data-testid="text-find-next"
          aria-label="다음 일치"
          title="다음 일치 (Enter)"
          disabled={!found.total}
          onClick={() => step(1)}
        >
          <Icon name="chevron-down" />
        </button>
      </search>
      {partial && wholeFile ? (
        <WholeFileFindPanel key={findKey(wholeFile)} source={wholeFile} query={query} />
      ) : null}
      <pre className="viewer-lines" title={label} ref={linesRef}>
        {visible.map((line, index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: line number is the identity
          <span className="viewer-line" key={index}>
            <span className="viewer-ln" aria-hidden="true">
              {String(index + 1).padStart(digits, " ")}
            </span>
            <span className="viewer-lt">
              {highlightFound(line, pattern, find, found.before[index] ?? 0, current)}
            </span>
            {"\n"}
          </span>
        ))}
      </pre>
      {lines.length > limit ? (
        <button type="button" className="button" onClick={() => setShown(limit + LINE_WINDOW)}>
          더 보기 ({Math.min(LINE_WINDOW, lines.length - limit).toLocaleString("ko-KR")}줄 더 · 전체{" "}
          {lines.length.toLocaleString("ko-KR")}줄)
        </button>
      ) : null}
    </div>
  );
}

interface SourceViewProps {
  runId: string;
  preview: SourcePreview;
  terms: string[];
  searchHit?: boolean;
  onOpenHex: (offset: number, length?: number) => void;
}

export function SourceView({ runId, preview, terms, searchHit = false, onOpenHex }: SourceViewProps) {
  const [full, setFull] = useState<SourceText | null>(null);
  const [loadState, setLoadState] = useState<{ busy: boolean; error: string | null }>({
    busy: false,
    error: null,
  });
  // A text file the server answered as bytes (over its size limit): read the capped prefix at once.
  // Both reads go through source-text, so the server masks secrets as in its preview.
  const prefix = useAsync(isTextPrefixPreview(preview) ? `${runId}|${preview.path}` : null, (signal) =>
    fetchSourceText(runId, preview.path, FULL_TEXT_MAX_BYTES, signal),
  );
  const head = prefix.status === "ok" ? prefix.data : null;
  const text = full?.text ?? head?.text ?? preview.text ?? "";
  // The text shown is the loaded one, else the preview's: each says whether the server masked it.
  const redacted = (full ?? head ?? preview).redacted === true;
  const plist = preview.viewer_metadata?.strategy === "bounded-plist-parse";
  const jsonl = [".jsonl", ".ndjson"].includes(preview.extension.toLowerCase());
  const partial = full ? !full.complete : head ? !head.complete : preview.truncated === true;
  const lineInfo = jsonl ? preview.json?.line_info : undefined;

  const loadMore = async () => {
    setLoadState({ busy: true, error: null });
    try {
      setFull(await fetchSourceText(runId, preview.path, FULL_TEXT_MAX_BYTES));
      setLoadState({ busy: false, error: null });
    } catch (error) {
      setLoadState({ busy: false, error: errorText(error) });
    }
  };

  const textFirst = useMemo(
    () => searchHit && countHits(text, keywordPattern(terms)) > 0,
    [searchHit, text, terms],
  );
  const pane =
    hasPane(preview) && !redacted ? (
      <DocumentPane runId={runId} path={preview.path} below={textFirst} />
    ) : null;
  return (
    <div className="viewer-source">
      {plist ? (
        <p className="viewer-note">Property list의 키 경로와 값입니다. 이진 값은 크기만 표시합니다.</p>
      ) : null}
      {preview.viewer_metadata?.strategy === "redacted-jsonl-text" ? (
        <p className="viewer-note">일부 내용을 가려 미리보기의 줄 번호가 원본과 다를 수 있습니다.</p>
      ) : null}
      {preview.preview_type === "json" && preview.json ? (
        <p className="viewer-note">
          {jsonl ? "미리보기에서 해석한 레코드" : "JSON 항목"} {preview.json.item_count ?? 0}개
          {preview.json.truncated ? " · 구조 요약이 제한되었습니다" : ""}
        </p>
      ) : null}
      {lineInfo?.invalid_count ? (
        <p className="viewer-note">
          해석하지 못한 줄 {lineInfo.invalid_count}개
          {lineInfo.invalid_lines?.length ? ` (줄 ${lineInfo.invalid_lines.join(", ")})` : ""}
        </p>
      ) : null}
      {lineInfo?.records?.length ? (
        <details className="viewer-details">
          <summary>JSONL 레코드와 키</summary>
          <ul className="viewer-outline">
            {lineInfo.records.map(({ line, keys }) => (
              <li className="viewer-break" key={line}>
                <strong>{line}줄</strong> · {keys.length ? keys.join(", ") : "표시할 키 없음"}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      {preview.preview_type === "xml" && preview.xml ? (
        <details className="viewer-details">
          <summary>
            XML 구조 · 루트 {preview.xml.root_tag || "알 수 없음"} · 노드 {preview.xml.nodes?.length ?? 0}개
          </summary>
          <ul className="viewer-outline">
            {(preview.xml.nodes || []).map((node, index) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: outline order is the identity
              <li key={index}>
                <code>{node.path || node.tag}</code> {node.text}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      {head && !head.complete ? (
        <p className="viewer-note" data-testid="source-prefix-note">
          {bytesLabel(preview.size)} 파일의 처음 2 MB만 읽어 표시합니다. 그 뒤의 내용은 '파일 전체에서 찾기'로
          찾거나 원본 받기로 확인하세요.
        </p>
      ) : null}
      {redacted ? <RedactionNote /> : null}
      {textFirst ? pane && <PaneBelow /> : pane}
      {prefix.status === "loading" ? (
        <ViewerSkeleton label="텍스트 불러오는 중…" />
      ) : prefix.status === "error" ? (
        <p className="error-text">텍스트를 불러오지 못했습니다: {prefix.error}</p>
      ) : text ? (
        <TextLines
          text={text}
          terms={terms}
          label={`${preview.name} 원본 텍스트`}
          partial={partial}
          wholeFile={plist ? undefined : { runId, path: preview.path, scope: "파일 전체", onOpenHex }}
        />
      ) : (
        <p className="viewer-empty">표시할 텍스트가 없습니다.</p>
      )}
      {textFirst ? pane : null}
      {preview.truncated && (plist || jsonl) ? (
        <p className="viewer-note">
          범위와 크기를 제한한 미리보기입니다. 전체 파일은 원본 받기로 확인하세요.
        </p>
      ) : null}
      {preview.truncated && !full && !plist && !jsonl ? (
        <div className="viewer-more">
          <p className="viewer-note">
            미리보기는 처음 {(preview.text ?? "").length.toLocaleString("ko-KR")}자만 표시합니다.
          </p>
          <button type="button" className="button" onClick={loadMore} disabled={loadState.busy}>
            {loadState.busy ? "불러오는 중…" : "더 보기 (최대 2 MB)"}
          </button>
        </div>
      ) : null}
      {full && !full.complete ? (
        <p className="viewer-note">처음 2 MB만 표시합니다. 전체 내용은 원본 받기로 확인하세요.</p>
      ) : null}
      {loadState.error ? (
        <p className="error-text">전체 텍스트를 불러오지 못했습니다: {loadState.error}</p>
      ) : null}
    </div>
  );
}
