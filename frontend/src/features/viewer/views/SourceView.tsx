import { useMemo, useState } from "react";
import {
  fetchSourceText,
  type SourceAddress,
  type SourcePreview,
  type SourceText,
} from "../../../api/viewer";
import { bytesLabel } from "../fieldFormat";
import { viewerSourceKey } from "../fileSource";
import { isTextPrefixPreview } from "../modes";
import { errorText, useAsync } from "../useAsync";
import { ViewerSkeleton } from "../ViewerSkeleton";
import { countHits, highlight, keywordPattern } from "./Highlight";
import { RedactionNote } from "./RedactionNote";

/** What the text views read past the preview: the server's source-text cap (SOURCE_TEXT_MAX_BYTES). */
export const FULL_TEXT_MAX_BYTES = 2 * 1024 * 1024;
export const LINE_WINDOW = 2000;

interface TextLinesProps {
  text: string;
  terms: string[];
  label: string;
}

/** Line-numbered text with windowed rendering ("더 보기" adds LINE_WINDOW lines). */
export function TextLines({ text, terms, label }: TextLinesProps) {
  const lines = useMemo(() => text.split(/\r?\n/), [text]);
  const pattern = useMemo(() => keywordPattern(terms), [terms]);
  const [shown, setShown] = useState(LINE_WINDOW);
  const visible = lines.slice(0, shown);
  const digits = String(lines.length).length;
  const hits = useMemo(() => countHits(text, pattern), [text, pattern]);
  return (
    <div className="viewer-text">
      {pattern ? (
        <p className="viewer-note">
          검색어 강조 {hits.toLocaleString("ko-KR")}건 ({terms.join(", ")})
        </p>
      ) : null}
      <pre className="viewer-lines" title={label}>
        {visible.map((line, index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: line number is the identity
          <span className="viewer-line" key={index}>
            <span className="viewer-ln" aria-hidden="true">
              {String(index + 1).padStart(digits, " ")}
            </span>
            <span className="viewer-lt">{highlight(line, pattern)}</span>
            {"\n"}
          </span>
        ))}
      </pre>
      {lines.length > shown ? (
        <button
          type="button"
          className="viewer-button"
          onClick={() => setShown((value) => value + LINE_WINDOW)}
        >
          더 보기 ({Math.min(LINE_WINDOW, lines.length - shown).toLocaleString("ko-KR")}줄 더 · 전체{" "}
          {lines.length.toLocaleString("ko-KR")}줄)
        </button>
      ) : null}
    </div>
  );
}

interface SourceViewProps {
  runId: string;
  readonly source?: SourceAddress;
  preview: SourcePreview;
  terms: string[];
}

export function SourceView({ runId, preview, source = preview.path, terms }: SourceViewProps) {
  const [full, setFull] = useState<SourceText | null>(null);
  const [loadState, setLoadState] = useState<{ busy: boolean; error: string | null }>({
    busy: false,
    error: null,
  });
  // A text file the server answered as bytes (over its size limit): read the capped prefix at once.
  // Both reads go through source-text, so the server masks secrets as in its preview.
  const prefix = useAsync(isTextPrefixPreview(preview) ? viewerSourceKey(runId, source) : null, (signal) =>
    fetchSourceText(runId, source, FULL_TEXT_MAX_BYTES, signal),
  );
  const head = prefix.status === "ok" ? prefix.data : null;
  const text = full?.text ?? head?.text ?? preview.text ?? "";
  // The text shown is the loaded one, else the preview's: each says whether the server masked it.
  const redacted = (full ?? head ?? preview).redacted === true;
  const plist = preview.viewer_metadata?.strategy === "bounded-plist-parse";
  const jsonl = [".jsonl", ".ndjson"].includes(preview.extension.toLowerCase());
  const lineInfo = jsonl ? preview.json?.line_info : undefined;

  const loadMore = async () => {
    setLoadState({ busy: true, error: null });
    try {
      setFull(await fetchSourceText(runId, source, FULL_TEXT_MAX_BYTES));
      setLoadState({ busy: false, error: null });
    } catch (error) {
      setLoadState({ busy: false, error: errorText(error) });
    }
  };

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
          {bytesLabel(preview.size)} 파일의 처음 2 MB만 읽어 표시합니다. 전체 내용은 원본 열기로 확인하세요.
        </p>
      ) : null}
      {redacted ? <RedactionNote /> : null}
      {prefix.status === "loading" ? (
        <ViewerSkeleton label="텍스트 불러오는 중…" />
      ) : prefix.status === "error" ? (
        <p className="viewer-error">텍스트를 불러오지 못했습니다: {prefix.error}</p>
      ) : text ? (
        <TextLines text={text} terms={terms} label={`${preview.name} 원본 텍스트`} />
      ) : (
        <p className="viewer-empty">표시할 텍스트가 없습니다.</p>
      )}
      {preview.truncated && (plist || jsonl) ? (
        <p className="viewer-note">
          범위와 크기를 제한한 미리보기입니다. 전체 파일은 원본 열기로 확인하세요.
        </p>
      ) : null}
      {preview.truncated && !full && !plist && !jsonl ? (
        <div className="viewer-more">
          <p className="viewer-note">
            미리보기는 처음 {(preview.text ?? "").length.toLocaleString("ko-KR")}자만 표시합니다.
          </p>
          <button type="button" className="viewer-button" onClick={loadMore} disabled={loadState.busy}>
            {loadState.busy ? "불러오는 중…" : "더 보기 (최대 2 MB)"}
          </button>
        </div>
      ) : null}
      {full && !full.complete ? (
        <p className="viewer-note">처음 2 MB만 표시합니다. 전체 내용은 원본 열기로 확인하세요.</p>
      ) : null}
      {loadState.error ? (
        <p className="viewer-error">전체 텍스트를 불러오지 못했습니다: {loadState.error}</p>
      ) : null}
    </div>
  );
}
