import type { ReactNode } from "react";
import { type DocumentLook, fetchDocumentLook, fetchDocumentPicture } from "../../api/documentLook";
import { useAsync, useBlobUrl } from "../viewer/useAsync";
import { fetchPdfBlob } from "../viewer/views/PdfView";
import { pdfPage } from "./pdfPage";
import { SheetGrid } from "./SheetGrid";
import { createLimiter } from "./thumbnails";

/** WHY: evidence: documents take longer than pictures, which must not wait for them. */
const lookSlots = createLimiter(3);
/** WHY: evidence: a larger PDF would be sent whole to the browser for one small picture. */
const PDF_MAX_BYTES = 30_000_000;

export function lookLabel(look: DocumentLook): string {
  if (look.shape === "none") return "";
  if (look.picture) return "파일에 저장된 미리 보기";
  return look.shape === "pdf" ? "첫 쪽" : "앞부분 어림";
}

function extentOf(size: number): { rows: number; columns: number } {
  if (size <= 160) return { rows: 8, columns: 4 };
  return size <= 256 ? { rows: 12, columns: 5 } : { rows: 18, columns: 7 };
}

export function DocumentThumb({
  runId,
  path,
  size,
  markId,
}: {
  runId: string;
  path: string;
  size: number;
  markId?: string;
}) {
  const state = useAsync(`look|${runId}|${size}|${path}`, (signal) =>
    lookSlots(signal, () => fetchDocumentLook(runId, path, extentOf(size), signal)),
  );
  if (state.status === "error") return <None reason={state.error} />;
  if (state.status !== "ok") return <span className="thumb-placeholder">불러오는 중…</span>;
  const look = state.data;
  const said = [
    look.mismatch ? `실제 형식은 ${look.kind_name}(이름은 .${look.named})` : "",
    look.note ?? "",
  ].filter(Boolean);
  return (
    <>
      <Drawn runId={runId} path={path} size={size} look={look} />
      <span className="doc-badge" data-kind={look.shape === "none" ? undefined : look.kind}>
        {look.kind_name}
      </span>
      {look.mismatch || look.note ? (
        <span
          id={markId}
          className="doc-mark"
          role="img"
          aria-label={said.join(", ")}
          title={said.join("\n")}
        >
          !
        </span>
      ) : null}
    </>
  );
}

function None({ reason }: { reason: string }) {
  return (
    <span className="thumb-placeholder" title={reason}>
      미리 보기 없음
      <span className="thumb-reason">{reason}</span>
    </span>
  );
}

function Drawn({
  runId,
  path,
  size,
  look,
}: {
  runId: string;
  path: string;
  size: number;
  look: DocumentLook;
}) {
  if (look.shape === "none") return <None reason={look.reason} />;
  if (look.shape === "pdf") {
    return (look.size ?? 0) > PDF_MAX_BYTES ? (
      <None reason="30 MB가 넘는 PDF" />
    ) : (
      <Picture
        said={lookLabel(look)}
        id={`pdf|${runId}|${size}|${look.size}|${path}`}
        load={(signal, id) => pdfPage(id, size, (stop) => fetchPdfBlob(runId, path, stop), signal)}
      />
    );
  }
  if (look.shape === "sheet") {
    return (
      <>
        <SheetGrid look={look} />
        <span className="doc-said">{lookLabel(look)}</span>
      </>
    );
  }
  if (look.picture) {
    return (
      <Picture
        said={lookLabel(look)}
        id={`stored|${runId}|${size}|${look.size}|${path}`}
        load={(signal) => lookSlots(signal, () => fetchDocumentPicture(runId, path, size, signal))}
        otherwise={look.title || look.lines?.length ? <Paper look={look} /> : null}
      />
    );
  }
  return <Paper look={look} />;
}

function Paper({ look }: { look: DocumentLook }) {
  return (
    <>
      <span className={`doc-paper doc-${look.shape}`} aria-hidden="true">
        {look.title ? <b>{look.title}</b> : null}
        {(look.lines ?? []).map((line, at) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: the lines of one page never move
          <span key={at}>{line}</span>
        ))}
      </span>
      <span className="doc-said" data-above={look.kind_name.length > 6 || undefined}>
        앞부분 어림
      </span>
    </>
  );
}

function Picture({
  id,
  said,
  load,
  otherwise,
}: {
  said: string;
  id: string;
  load: (signal: AbortSignal, id: string) => Promise<Blob>;
  otherwise?: ReactNode;
}) {
  const image = useBlobUrl(id, (signal) => load(signal, id));
  if (image.status === "error") return otherwise ?? <None reason={image.error ?? ""} />;
  if (!image.url) return <span className="thumb-placeholder">불러오는 중…</span>;
  return (
    <>
      <img className="thumb-img" src={image.url} alt="" draggable={false} />
      <span className="doc-said" data-above={said.length > 8 || undefined}>
        {said}
      </span>
    </>
  );
}
