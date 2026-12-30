import { useMemo, useState } from "react";
import type { SourcePreview } from "../../../api/viewer";
import { isRenderablePdf } from "../modes";
import { DocumentPane, hasPane, PaneBelow } from "./DocumentPane";
import { countHits, keywordPattern } from "./Highlight";
import { PdfView, pdfPagesReason, usePdfDocument } from "./PdfView";
import { RedactionNote } from "./RedactionNote";
import { TextLines } from "./SourceView";

type Presentation = "pdf" | "text";

interface DocumentViewProps {
  runId: string;
  preview: SourcePreview;
  terms: string[];
  searchHit: boolean;
  onOpenOriginal: () => void;
}

export function DocumentView({ runId, preview, terms, searchHit, onOpenOriginal }: DocumentViewProps) {
  const text = preview.text ?? "";
  const pages = isRenderablePdf(preview);
  const pageless = pages ? pdfPagesReason(preview) : null;
  const pdf = pages && !(pageless && text);
  const hits = useMemo(() => countHits(text, keywordPattern(terms)), [text, terms]);
  const [chosen, setChosen] = useState<Presentation | null>(null);
  const presentation: Presentation = pdf ? (chosen ?? (searchHit && hits > 0 ? "text" : "pdf")) : "text";
  const [pagesShown, setPagesShown] = useState(false);
  if (presentation === "pdf" && !pagesShown) setPagesShown(true);
  const pdfDocument = usePdfDocument(runId, preview, pdf && (pagesShown || presentation === "pdf"));
  return (
    <div className="viewer-document" data-presentation={presentation}>
      {pdf ? (
        <fieldset className="segmented" aria-label="문서 표시 방식">
          <button type="button" aria-pressed={presentation === "pdf"} onClick={() => setChosen("pdf")}>
            PDF
          </button>
          <button type="button" aria-pressed={presentation === "text"} onClick={() => setChosen("text")}>
            추출 텍스트{terms.length && text ? ` · 검색어 ${hits.toLocaleString("ko-KR")}건` : ""}
          </button>
        </fieldset>
      ) : null}
      {presentation === "pdf" ? (
        <PdfView preview={preview} document={pdfDocument} onOpenOriginal={onOpenOriginal} />
      ) : (
        <ExtractedText
          runId={runId}
          preview={preview}
          terms={terms}
          instead={pageless}
          textFirst={searchHit && hits > 0}
        />
      )}
    </div>
  );
}

/** Text extracted from PDF/DOCX/etc. (source-preview runs the docs extractor). */
function ExtractedText({
  runId,
  preview,
  terms,
  instead,
  textFirst,
}: {
  runId: string;
  preview: SourcePreview;
  terms: string[];
  instead: string | null;
  textFirst: boolean;
}) {
  const text = preview.text ?? "";
  // "binary": the extractor failed and the API message says why. "hex": it ran and found no text.
  const failure = preview.preview_type === "binary" ? preview.message : "";
  const extension = preview.extension.toLowerCase();
  const layoutNote =
    extension === ".xlsx" || extension === ".cell"
      ? "시트 XML 경로와 셀 주소 순으로 표시합니다. 수식은 계산하지 않고 파일에 저장된 결과를 우선 표시합니다."
      : extension === ".pptx" || extension === ".show"
        ? "슬라이드 XML 파일 번호별로 표시합니다. 번호는 실제 발표 순서와 다를 수 있습니다."
        : "";
  const pane = hasPane(preview) ? <DocumentPane runId={runId} path={preview.path} below={textFirst} /> : null;
  if (!text) {
    return (
      <>
        {pane}
        <p className="viewer-empty">
          {failure ? `텍스트를 추출하지 못했습니다: ${failure}` : "추출된 텍스트가 없습니다."}
        </p>
      </>
    );
  }
  return (
    <>
      {instead ? <p className="viewer-note">{instead} 원본 모양이 아니라 뽑은 글자입니다.</p> : null}
      {preview.redacted ? <RedactionNote /> : null}
      {textFirst ? pane && <PaneBelow /> : pane}
      {preview.content_note ? <p className="viewer-note">{preview.content_note}</p> : null}
      <TextLines
        text={text}
        terms={terms}
        note={instead ? undefined : "글자만 (서식·그림 없음)"}
        label={`${preview.name} 추출 텍스트`}
        partial={preview.truncated}
        wholeFile={{ runId, path: preview.path, scope: "추출 본문 전체" }}
      />
      {layoutNote && !preview.redacted ? <p className="viewer-note">{layoutNote}</p> : null}
      {textFirst ? pane : null}
      {preview.truncated ? (
        <p className="viewer-note">
          추출 텍스트는 처음 {text.length.toLocaleString("ko-KR")}자만 표시합니다. 전체 문서는 원본 받기로
          확인하세요.
        </p>
      ) : null}
    </>
  );
}
