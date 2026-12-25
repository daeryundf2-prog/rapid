import { useEffect } from "react";
import type { SourceMetadata, SourcePreview } from "../../api/viewer";
import { lazyFeature } from "../../components/lazyFeature";
import type { ViewerMode, ViewerTarget } from "../../contracts/viewer";
import { ErrorState } from "../views/ViewState";
import type { useViewerRowContext } from "./adapter";
import { isRecordTarget, naturalMode, selectedEmailMessage } from "./modes";
import type { AsyncState } from "./useAsync";
import { ViewerSkeleton } from "./ViewerSkeleton";
import { FallbackView } from "./views/FallbackView";
import { HexView } from "./views/HexView";

const ArchiveView = lazyFeature(() => import("./views/ArchiveView").then((m) => m.ArchiveView));
const DocumentView = lazyFeature(() => import("./views/DocumentView").then((m) => m.DocumentView));
const EmailView = lazyFeature(() => import("./views/EmailView").then((m) => m.EmailView));
const ImageView = lazyFeature(() => import("./views/ImageView").then((m) => m.ImageView));
const MediaView = lazyFeature(() => import("./views/MediaView").then((m) => m.MediaView));
const SourceView = lazyFeature(() => import("./views/SourceView").then((m) => m.SourceView));
const SqliteView = lazyFeature(() => import("./views/SqliteView").then((m) => m.SqliteView));
const MetaView = lazyFeature(() => import("./views/MetaView").then((m) => m.MetaView));

const FORMAT_VIEWS: Partial<Record<ViewerMode, { preload: () => void }>> = {
  archive: ArchiveView,
  document: DocumentView,
  email: EmailView,
  image: ImageView,
  media: MediaView,
  source: SourceView,
  sqlite: SqliteView,
  meta: MetaView,
};

export interface ViewerBodyProps {
  target: ViewerTarget;
  mode: ViewerMode;
  /** Preview still loading and no mode chosen yet (artifact rows resolve to 메타 immediately). */
  resolving: boolean;
  highlight: ViewerTarget["highlight"];
  /** WHY: evidence view: Bumped by every "원본 위치 열기": the view starts again at the location. */
  openSeq?: number;
  previewState: AsyncState<SourcePreview>;
  metadata: SourceMetadata | null;
  metadataError: string | null;
  hashBusy: boolean;
  row: ReturnType<typeof useViewerRowContext>;
  sessionMarks: string[];
  terms: string[];
  onComputeHash: () => void;
  onOpenHex: (offset: number, length?: number) => void;
  onOpenPath: (path: string) => void;
  onCopy: (text: string, sentence: string) => void;
  /** Download the original (the viewer's 원본 열기 command): the way out of a view that cannot show the file. */
  onOpenOriginal: () => void;
  onRetry?: () => void;
}

/** The active mode's view of the target: loading and error states first, then one view per mode. */
export function ViewerBody(props: ViewerBodyProps) {
  const { target, mode, previewState, metadata, highlight, openSeq = 0 } = props;
  // Fetch the mode's view chunk alongside the preview (a deep link knows its mode before the
  // preview arrives), so the view renders as soon as the preview does.
  useEffect(() => {
    FORMAT_VIEWS[mode]?.preload();
  }, [mode]);
  const hexKey = `${target.sourcePath}|${highlight?.offset ?? ""}|${openSeq}`;
  const recordKey = `${target.ref.collection}:${target.ref.locator}`;
  const preview = previewState.status === "ok" ? previewState.data : null;
  if (
    props.resolving ||
    (mode !== "meta" &&
      target.sourcePath &&
      (previewState.status === "loading" || previewState.status === "idle"))
  ) {
    return <ViewerSkeleton label="원본을 불러오는 중…" />;
  }
  if (mode === "meta" || !target.sourcePath) {
    return (
      <MetaView
        target={target}
        preview={preview}
        metadata={metadata}
        metadataError={props.metadataError}
        hashBusy={props.hashBusy}
        row={props.row}
        sessionMarks={props.sessionMarks}
        onComputeHash={props.onComputeHash}
        onOpenHex={props.onOpenHex}
      />
    );
  }
  if (mode === "hex" && !preview && previewState.status === "error") {
    if (!metadata) {
      // The size comes from source-metadata: when that failed too (a 404 for a deleted
      // snapshot file), say so — never an endless "확인하는 중".
      if (props.metadataError) {
        return (
          <div className="viewer-error" data-testid="viewer-hex-error">
            <ErrorState
              message={`원본을 불러오지 못했습니다: ${previewState.error} · 파일 정보: ${props.metadataError}`}
              onRetry={props.onRetry}
            />
          </div>
        );
      }
      return <ViewerSkeleton label="파일 크기를 확인하는 중…" shape="table" />;
    }
    return (
      <HexView
        key={hexKey}
        runId={target.runId}
        path={target.sourcePath}
        size={metadata.size}
        highlight={highlight}
      />
    );
  }
  if (previewState.status === "error" || !preview) {
    return (
      <div className="viewer-error" data-testid="viewer-preview-error">
        <ErrorState message={`원본을 불러오지 못했습니다: ${previewState.error}`} onRetry={props.onRetry} />
      </div>
    );
  }
  switch (mode) {
    case "source":
      return (
        <SourceView
          key={preview.path}
          runId={target.runId}
          preview={preview}
          terms={props.terms}
          onOpenHex={props.onOpenHex}
        />
      );
    case "document":
      return (
        <DocumentView
          key={preview.path}
          runId={target.runId}
          preview={preview}
          terms={props.terms}
          onOpenOriginal={props.onOpenOriginal}
        />
      );
    case "hex": {
      const hex = (
        <HexView
          key={hexKey}
          runId={target.runId}
          path={target.sourcePath}
          size={preview.size}
          highlight={highlight}
        />
      );
      // Hex as the last resort (no viewer for this type, and no record range to look at): say so.
      return naturalMode(preview) === "hex" && !highlight ? (
        <FallbackView preview={preview} onOpenOriginal={props.onOpenOriginal}>
          {hex}
        </FallbackView>
      ) : (
        hex
      );
    }
    case "sqlite":
      // Keyed by the record too: selecting another row of the same database re-opens on that row's
      // table, never the previous row's page (D30-2).
      return (
        <SqliteView
          key={`${preview.path}|${recordKey}|${openSeq}`}
          runId={target.runId}
          preview={preview}
          highlight={highlight}
          record={isRecordTarget(target)}
        />
      );
    case "image":
      return (
        <ImageView
          key={preview.path}
          runId={target.runId}
          preview={preview}
          onOpenPath={props.onOpenPath}
          onOpenOriginal={props.onOpenOriginal}
        />
      );
    case "email":
      return (
        <EmailView
          key={`${preview.path}|${recordKey}`}
          runId={target.runId}
          preview={preview}
          terms={props.terms}
          onCopy={props.onCopy}
          selection={
            isRecordTarget(target) && highlight?.message
              ? selectedEmailMessage(preview, highlight.message)
              : undefined
          }
        />
      );
    case "media":
      return (
        <MediaView
          key={preview.path}
          runId={target.runId}
          preview={preview}
          onCopy={props.onCopy}
          onOpenOriginal={props.onOpenOriginal}
        />
      );
    case "archive":
      return (
        <ArchiveView
          key={preview.path}
          runId={target.runId}
          preview={preview}
          onOpenPath={props.onOpenPath}
        />
      );
    default:
      return null;
  }
}
