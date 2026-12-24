import { useEffect, useId } from "react";
import { announce } from "../../../a11y/announcer";
import type { SourceMetadata, SourcePreview } from "../../../api/viewer";
import type { GridRow } from "../../../contracts/collection";
import type { ViewerTarget } from "../../../contracts/viewer";
import { shownPath } from "../../../state/evidenceView";
import { useTimezone } from "../../../state/hooks";
import { evidenceTime } from "../../../utils/time";
import { REVIEW_LABELS, rowTimeZone } from "../../grid/columns/common";
import { NTFS_EMPTY_HINT, NTFS_RUN_COMMAND } from "../../grid/columns/files";
import { EmptyHintLink } from "../../grid/EmptyHintLink";
import { noteKey, useSessionNote } from "../../grid/sessionNotes";
import { locatorText } from "../citation";
import { isSourceMissing } from "../evidenceInfo";
import { recordLayout } from "../fieldSheets";
import { isDirectoryTarget } from "../modes";
import { CrossCaseSection } from "./meta/CrossCaseSection";
import { TimeValue } from "./meta/EntryValue";
import { EvidenceTail } from "./meta/EvidenceTail";
import { Fact } from "./meta/Fact";
import { FileFacts, HashFacts, PREVIEW_STATUS } from "./meta/fileFacts";
import { usePromotedColumns } from "./meta/promotedColumns";
import { ntfsProvenance, provenanceEntries } from "./meta/provenance";
import { GovernanceSection, RecordBanners, RecordSection } from "./meta/RecordSection";

interface MetaViewProps {
  target: ViewerTarget;
  preview: SourcePreview | null;
  metadata: SourceMetadata | null;
  metadataError: string | null;
  hashBusy: boolean;
  row: GridRow | null;
  onComputeHash: () => void;
  onOpenHex: (offset: number) => void;
}

export function MetaView({
  target,
  preview,
  metadata,
  metadataError,
  hashBusy,
  row,
  onComputeHash,
  onOpenHex,
}: MetaViewProps) {
  const { timezone } = useTimezone();
  const sessionNote = useSessionNote(noteKey(target.runId, target.ref));
  const note = sessionNote ?? (typeof row?.fields.note === "string" ? row.fields.note : "");
  const formatTime = (value: number | string | undefined) => {
    const reading = evidenceTime(value ?? null, timezone);
    return reading ? reading.text : value === undefined || value === "" ? "—" : String(value);
  };
  const directory = isDirectoryTarget(target, preview) || metadata?.is_directory === true;
  const sourceMissing = !directory && Boolean(target.sourcePath) && isSourceMissing(metadataError);
  useEffect(() => {
    if (sourceMissing) announce("원본 파일이 이 PC에 없습니다", { politeness: "assertive" });
  }, [sourceMissing]);
  const hashes = metadata?.hashes;
  const previewStatus = preview?.viewer_metadata?.preview_status;
  const limitations = preview?.viewer_limitations ?? [];
  const ntfs = ntfsProvenance(row, formatTime);
  const ntfsHintId = useId();
  const layout = recordLayout(row);
  const columns = usePromotedColumns(row);
  const hasRecord =
    layout.core.length + layout.provenance.length + layout.other.length + layout.governance.length > 0 ||
    layout.table !== null;
  const isArtifact = row?.ref.collection === "artifacts";
  return (
    <div className="meta-view">
      <RecordBanners row={row} />
      {sourceMissing ? (
        <p className="meta-notice" data-testid="source-missing">
          원본 파일이 이 PC의 다음 위치에 없습니다:{" "}
          <span className="mono viewer-break">{target.sourcePath}</span>
        </p>
      ) : null}
      {directory ? (
        <p className="meta-notice" data-testid="directory-info">
          디렉터리입니다. 미리보기와 해시가 없습니다. 디렉터리 안의 파일을 선택하세요. 경로:{" "}
          <span className="mono viewer-break">
            {target.sourcePath ? shownPath(target.sourcePath, target.runId) : ""}
          </span>
        </p>
      ) : null}
      {hasRecord ? (
        <RecordSection
          key={`record:${row?.rowKey ?? locatorText(target)}`}
          row={row}
          layout={layout}
          runId={target.runId}
          columns={columns}
        />
      ) : null}
      <CrossCaseSection row={row} runId={target.runId} />
      <section aria-label="출처">
        <h3 className="viewer-subtitle">출처</h3>
        <dl className="viewer-dl">
          <Fact term="처리 작업" className="mono">
            {target.runId}
          </Fact>
          <Fact term="레코드 위치" className="mono viewer-break">
            {locatorText(target)}
          </Fact>
          {target.ref.caseDbId !== undefined ? <Fact term="케이스 DB ID">{target.ref.caseDbId}</Fact> : null}
          {provenanceEntries(row).map(([key, value]) => (
            <Fact key={key} term={key} className="viewer-break">
              {value}
            </Fact>
          ))}
          {row?.timestamp ? (
            <Fact term="행 시각">
              <TimeValue
                value={row.timestamp}
                label="행 시각"
                sourceZone={rowTimeZone(row)}
                runId={target.runId}
              />
            </Fact>
          ) : null}
          {ntfs?.entries.map(([key, value]) => (
            <Fact key={key} term={key} className="viewer-break">
              {value}
            </Fact>
          ))}
        </dl>
        {ntfs && !ntfs.joined && !ntfs.reason ? (
          <p className="meta-hint" data-testid="ntfs-hint">
            <span id={ntfsHintId}>{NTFS_EMPTY_HINT}</span>{" "}
            <EmptyHintLink
              hint={{ text: NTFS_EMPTY_HINT, command: NTFS_RUN_COMMAND, commandLabel: "실행" }}
              hintId={ntfsHintId}
            />
          </p>
        ) : null}
      </section>
      <section aria-label="파일 정보">
        <h3 className="viewer-subtitle">파일</h3>
        <FileFacts target={target} preview={preview} metadata={metadata} />
        {metadataError ? (
          <p className="viewer-error">메타데이터를 불러오지 못했습니다: {metadataError}</p>
        ) : null}
      </section>
      {target.sourcePath ? (
        <section aria-label={isArtifact ? "컨테이너 파일 해시" : "파일 해시"}>
          <h3 className="viewer-subtitle">{isArtifact ? "컨테이너 파일 해시" : "파일 해시"}</h3>
          {hashes?.sha256 ? (
            <HashFacts sha256={hashes.sha256} sha1={hashes.sha1} md5={hashes.md5} />
          ) : (
            <p className="viewer-note">
              {hashBusy ? "해시 계산 중…" : "아직 해시를 계산하지 않았습니다."}{" "}
              {!hashBusy ? (
                <button type="button" className="viewer-button" onClick={onComputeHash}>
                  지금 계산
                </button>
              ) : null}
            </p>
          )}
          {preview?.container_path ? (
            <p className="viewer-note">이 항목이 들어 있는 압축 파일이나 메일함의 해시입니다.</p>
          ) : null}
        </section>
      ) : null}
      {previewStatus || limitations.length || !target.sourcePath ? (
        <details
          className="viewer-details"
          data-testid="viewer-validation"
          key={`validation:${locatorText(target)}`}
        >
          <summary>검증 상태</summary>
          {previewStatus || !target.sourcePath ? (
            <dl className="viewer-dl">
              {previewStatus ? (
                <Fact term="미리보기">{PREVIEW_STATUS[previewStatus] ?? previewStatus}</Fact>
              ) : null}
              {/* A record with a source path reads its hash, or that none was computed, in 파일 해시 above. */}
              {target.sourcePath ? null : (
                <Fact term="해시 상태">{metadata?.hash_status === "computed" ? "계산됨" : "미계산"}</Fact>
              )}
            </dl>
          ) : null}
          {limitations.length ? (
            <details className="viewer-details">
              <summary>뷰어 한계 {limitations.length}건</summary>
              <ul>
                {limitations.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </details>
          ) : null}
        </details>
      ) : null}
      {/* The verdict itself is the detail head's line (DetailContext). */}
      {row?.tags.length || note ? (
        <section aria-label="리뷰 상태">
          <h3 className="viewer-subtitle">리뷰</h3>
          <dl className="viewer-dl">
            {row?.tags.length ? <Fact term="태그">{row.tags.join(", ")}</Fact> : null}
            {note ? (
              <>
                <dt>메모</dt>
                <dd className="viewer-break" data-testid="meta-note">
                  {note}
                </dd>
              </>
            ) : null}
          </dl>
        </section>
      ) : null}
      {/* U-F8 fixed tail: the same seven evidence facts on every row, "없음" with a reason. */}
      <EvidenceTail target={target} row={row} onOpenHex={onOpenHex} />
      <GovernanceSection layout={layout} row={row} runId={target.runId} />
    </div>
  );
}
