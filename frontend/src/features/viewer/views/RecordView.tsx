import type { SourceMetadata, SourcePreview } from "../../../api/viewer";
import { CommandButton } from "../../../commands/CommandButton";
import type { GridRow } from "../../../contracts/collection";
import type { ViewerTarget } from "../../../contracts/viewer";
import { ErrorState } from "../../views/ViewState";
import { locatorText } from "../citation";
import { isSourceMissing } from "../evidenceInfo";
import { recordLayout } from "../fieldSheets";
import { fileKind, recordsKind } from "../fileKind";
import { DOCUMENT_EXTENSIONS, hasRecordTab, isDirectoryTarget, naturalMode, REASONS } from "../modes";
import type { RecordHeadModel } from "../recordHeadModel";
import { CrossCaseSection } from "./meta/CrossCaseSection";
import { FileFacts } from "./meta/fileFacts";
import { usePromotedColumns } from "./meta/promotedColumns";
import { RecordBanners, RecordSection } from "./meta/RecordSection";
import { SourceNotices } from "./SourceNotices";

function noContentReason(preview: SourcePreview): string | null {
  const extension = (preview.extension || "").toLowerCase();
  if (preview.size === 0) return REASONS.emptyFile;
  if (preview.content_note) return preview.content_note;
  if (preview.preview_type === "binary" && preview.message) {
    return `내용을 읽지 못했습니다: ${preview.message}`;
  }
  // WHY: source-preview never extracts text from a document inside a ZIP, so "no text found" would be a false statement about the evidence.
  if (DOCUMENT_EXTENSIONS.has(extension) && preview.container_path) {
    return "압축 파일 안의 문서는 여기서 글자를 뽑지 않습니다. 원본 받기로 내려받아 확인하세요.";
  }
  if (DOCUMENT_EXTENSIONS.has(extension)) return "이 문서에서 글자를 찾지 못했습니다.";
  if (extension === ".zip") return REASONS.nestedArchive;
  return null;
}

interface RecordViewProps {
  target: ViewerTarget;
  row: GridRow | null;
  head: RecordHeadModel | null;
  preview: SourcePreview | null;
  previewError: string | null;
  metadata: SourceMetadata | null;
  metadataError: string | null;
  onOpenOriginal: () => void;
  onShowHex: () => void;
  onRetry?: () => void;
}

export function RecordView(props: RecordViewProps) {
  const { target, row, head, preview, previewError, metadata, metadataError } = props;
  const layout = recordLayout(row);
  const columns = usePromotedColumns(row);
  const hasRecord =
    layout.core.length + layout.provenance.length + layout.other.length + layout.governance.length > 0 ||
    layout.table !== null;
  const decoded = row !== null && (hasRecordTab(target) || !target.sourcePath);
  const file = !decoded && !isDirectoryTarget(target, preview);
  const reason =
    preview && (preview.size === 0 || naturalMode(preview) === "hex") ? noContentReason(preview) : null;
  const kind = preview ? fileKind(preview.name, preview.extension || "") : null;
  return (
    <div className="meta-view" data-testid="record-view">
      {decoded && head ? (
        <div className="record-lead">
          {head.summary ? <p className="record-lead-text viewer-break">{head.summary}</p> : null}
          {head.time ? (
            <p>
              {head.time.label}: {head.time.text}
            </p>
          ) : null}
        </div>
      ) : null}
      <RecordBanners row={row} />
      <SourceNotices target={target} preview={preview} metadata={metadata} metadataError={metadataError} />
      {decoded && reason ? <p className="viewer-note">원본 파일: {reason}</p> : null}
      {previewError && !(decoded && isSourceMissing(metadataError)) ? (
        <div data-testid="viewer-preview-error">
          <ErrorState
            message={`원본을 불러오지 못했습니다: ${previewError}${metadataError ? ` · 파일 정보: ${metadataError}` : ""}`}
            onRetry={props.onRetry}
          />
        </div>
      ) : null}
      {file ? (
        <section aria-label="파일" data-testid="viewer-no-content">
          {preview ? (
            <div className="record-lead">
              {kind ? <p className="record-lead-text">{kind} (파일 이름 기준)</p> : null}
              <p>{reason ?? "이 형식은 내용을 보여 주는 화면이 없습니다."}</p>
            </div>
          ) : null}
          <FileFacts target={target} preview={preview} metadata={metadata} />
          {target.sourcePath ? (
            <div className="viewer-row record-lead-actions">
              {recordsKind(target.sourcePath) ? (
                <CommandButton command="navigate.records-of-file" label="뽑은 기록 보기" />
              ) : null}
              {preview?.size === 0 ? null : (
                <button type="button" className="button" onClick={props.onShowHex}>
                  헥스 보기
                </button>
              )}
              <button type="button" className="button" onClick={props.onOpenOriginal}>
                원본 받기
              </button>
            </div>
          ) : null}
        </section>
      ) : null}
      {decoded && hasRecord ? (
        <RecordSection
          key={`record:${row?.rowKey ?? locatorText(target)}`}
          row={row}
          layout={layout}
          runId={target.runId}
          columns={columns}
        />
      ) : null}
      <CrossCaseSection row={row} runId={target.runId} />
    </div>
  );
}
