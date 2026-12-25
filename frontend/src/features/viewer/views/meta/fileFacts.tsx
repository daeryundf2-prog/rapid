import { isArchiveEntryPath, type SourceMetadata, type SourcePreview } from "../../../../api/viewer";
import type { ViewerTarget } from "../../../../contracts/viewer";
import { shownPath, useEvidenceView } from "../../../../state/evidenceView";
import { zipTimeLabel } from "../ArchiveView";
import { HashValue } from "./CopyButton";
import { TimeValue } from "./EntryValue";
import { Fact } from "./Fact";

const PREVIEW_STATUS: Record<string, string> = {
  available: "미리보기 가능",
  "metadata-only": "메타데이터만",
  "not-available": "미리보기 없음",
  "parse-failed": "해석 실패",
  capped: "크기 상한 초과",
};

interface FileFactsProps {
  preview: SourcePreview | null;
  metadata: SourceMetadata | null;
}

export function FileFacts({ target, preview, metadata }: FileFactsProps & { target: ViewerTarget }) {
  // 파일 섹션은 값이 있는 줄만 그린다: "—"로 채운 줄은 자리만 먹고 아무 사실도 말하지 않는다.
  // WHY: source-metadata describes the ZIP itself for an `archive.zip::member` path; the member's own size, type and time come with its preview.
  const member = isArchiveEntryPath(target.sourcePath ?? "");
  const file = member ? null : metadata;
  const size = file?.size ?? preview?.size;
  const mime = file?.mime_type ?? preview?.mime_type;
  const modified = file?.modified_at ?? preview?.modified_at;
  const view = useEvidenceView(target.runId);
  const shown = target.sourcePath ? shownPath(target.sourcePath, target.runId) : "";
  return (
    <dl className="viewer-dl">
      <Fact term="경로" className="mono viewer-break">
        {shown || "원본 경로 없음(파생 항목)"}
      </Fact>
      {preview?.container_path ? (
        <Fact term="컨테이너" className="mono viewer-break">
          {shownPath(preview.container_path, target.runId)}
        </Fact>
      ) : null}
      {target.sourcePath && shown !== target.sourcePath ? (
        <Fact term={view?.extracted ? "추출 사본 위치" : "이 PC의 위치"} className="mono viewer-break">
          {target.sourcePath}
        </Fact>
      ) : null}
      {typeof size === "number" ? <Fact term="크기">{`${size.toLocaleString("ko-KR")}바이트`}</Fact> : null}
      {mime ? <Fact term="MIME">{mime}</Fact> : null}
      {modified ? (
        <Fact term="수정 시각">
          {/* WHY: a ZIP member's timestamp is a DOS wall clock with no zone (APPNOTE 4.4.6): shown as recorded. */}
          {member ? (
            `${zipTimeLabel(String(modified))} (ZIP 기록 · 시간대 미상)`
          ) : (
            <TimeValue value={modified} label="수정 시각" kind="modified" runId={target.runId} />
          )}
        </Fact>
      ) : null}
      {file?.created_at ? (
        <Fact term="생성 시각">
          <TimeValue value={file.created_at} label="생성 시각" kind="created" runId={target.runId} />
        </Fact>
      ) : null}
    </dl>
  );
}

export function HashFacts({ sha256, sha1, md5 }: { sha256: string; sha1?: string; md5?: string }) {
  return (
    <dl className="viewer-dl">
      <Fact term="SHA-256" className="meta-hash-dd">
        <HashValue value={sha256} label="SHA-256" />
      </Fact>
      <Fact term="SHA-1" className="meta-hash-dd">
        {sha1 ? <HashValue value={sha1} label="SHA-1" /> : "—"}
      </Fact>
      <Fact term="MD5" className="meta-hash-dd">
        {md5 ? <HashValue value={md5} label="MD5" /> : "—"}
      </Fact>
    </dl>
  );
}

export function ValidationFacts({ preview, metadata }: FileFactsProps) {
  const status = preview?.viewer_metadata?.preview_status;
  return (
    <dl className="viewer-dl">
      {status ? <Fact term="미리보기">{PREVIEW_STATUS[status] ?? status}</Fact> : null}
      <Fact term="해시 상태">
        {metadata ? (metadata.hash_status === "computed" ? "계산됨" : "미계산") : "알 수 없음"}
      </Fact>
    </dl>
  );
}
