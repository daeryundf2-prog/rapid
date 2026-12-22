import { Fragment, useId, useMemo } from "react";
import type { SourceMetadata, SourcePreview } from "../../../api/viewer";
import type { GridRow, ReviewStatus } from "../../../contracts/collection";
import type { ViewerTarget } from "../../../contracts/viewer";
import { useTimezone } from "../../../state/hooks";
import { evidenceTime } from "../../../utils/time";
import { useFilterStore } from "../../filters/filterStore";
import { useGridLocalStore } from "../../grid/adapter";
import { defaultFieldHeaders } from "../../grid/columns/artifacts";
import { NTFS_EMPTY_HINT, NTFS_RUN_COMMAND } from "../../grid/columns/files";
import { EmptyHintLink } from "../../grid/EmptyHintLink";
import { noteKey, useSessionNote } from "../../grid/sessionNotes";
import { usePromotedFields } from "../../grid/usePromotedFields";
import { setViewerTarget, useViewerRouteMode } from "../adapter";
import { locatorText } from "../citation";
import { isSourceMissing } from "../evidenceInfo";
import { recordLayout } from "../fieldSheets";
import { isDirectoryTarget } from "../modes";
import { HashValue } from "./meta/CopyButton";
import { CrossCaseSection } from "./meta/CrossCaseSection";
import { TimeValue } from "./meta/EntryValue";
import { EvidenceTail } from "./meta/EvidenceTail";
import { GovernanceSection, RecordBanners, RecordSection } from "./meta/RecordSection";
import { metaLabel } from "./metaLabels";

export const REVIEW_LABELS: Record<ReviewStatus, string> = {
  relevant: "관련 있음",
  "needs-review": "재검토",
  excluded: "제외",
  "include-in-report": "보고서 포함",
};

const PREVIEW_STATUS: Record<string, string> = {
  available: "미리보기 가능",
  "metadata-only": "메타데이터만",
  "not-available": "미리보기 없음",
  "parse-failed": "해석 실패",
  capped: "크기 상한 초과",
};

function provenanceEntries(row: GridRow | null): Array<[string, string]> {
  if (!row) return [];
  const out: Array<[string, string]> = [];
  // Output-file rows reuse artifactType for their kind (보고 종류 filter): call it 종류 there.
  if (row.artifactType)
    out.push([row.ref.collection === "outputs" ? "종류" : "아티팩트 유형", row.artifactType]);
  if (row.provider) out.push(["수집기(provider)", row.provider]);
  const record = row.fields.artifact_record;
  if (record && typeof record === "object") {
    for (const [key, value] of Object.entries(record as Record<string, unknown>)) {
      if (value === null || value === undefined || value === "") continue;
      if (typeof value === "object") continue;
      const label = key === "artifact_id" ? "아티팩트 ID" : metaLabel(key);
      out.push([label ? `레코드 ${label}` : `artifact_record.${key}`, String(value)]);
      if (out.length > 24) break;
    }
  }
  return out;
}

/**
 * Files rows: NTFS provenance from the newest NTFS-meta analysis (plan analysis-workbench-p1
 * U-P1-3). `joined` is false until such an analysis exists (the section then links to it).
 */
function ntfsProvenance(
  row: GridRow | null,
  formatTime: (value: number | string | undefined) => string,
): { joined: boolean; reason: string | null; entries: Array<[string, string]> } | null {
  if (row?.ref.collection !== "files") return null;
  const record =
    row.fields.ntfs && typeof row.fields.ntfs === "object"
      ? (row.fields.ntfs as Record<string, unknown>)
      : null;
  const text = (value: unknown) =>
    typeof value === "string" || typeof value === "number" ? String(value) : "";
  const time = (value: unknown) =>
    typeof value === "string" || typeof value === "number" ? formatTime(value) : "—";
  const joined = typeof row.fields.ntfsJoinId === "string" && row.fields.ntfsJoinId !== "";
  // An NTFS-meta analysis exists but the server did not join it (too_large / no_volume_prefix / skipped).
  const reason =
    !joined && typeof row.fields.ntfsJoinReason === "string" && row.fields.ntfsJoinReason
      ? row.fields.ntfsJoinReason
      : null;
  const entries: Array<[string, string]> = [
    ["파일 시스템", text(row.fields.filesystem) || "—"],
    ["소스 이미지 경로", text(row.fields.sourceImage) || "—"],
  ];
  if (joined) {
    entries.push(
      ["MFT 엔트리", record ? text(record.entry_number) || "—" : "일치하는 MFT 레코드 없음"],
      ["생성 시각(NTFS)", time(record?.created_at)],
      ["접근 시각(NTFS)", time(record?.accessed_at)],
      ["MFT 수정 시각", time(record?.mft_modified_at)],
    );
    if (record && typeof record.in_use === "boolean")
      entries.push(["MFT 사용 중", record.in_use ? "예" : "아니오"]);
  } else if (reason) {
    entries.push(["NTFS 조인", reason]);
  }
  return { joined, reason, entries };
}

interface MetaViewProps {
  target: ViewerTarget;
  preview: SourcePreview | null;
  metadata: SourceMetadata | null;
  metadataError: string | null;
  hashBusy: boolean;
  row: GridRow | null;
  sessionMarks: string[];
  onComputeHash: () => void;
}

export function MetaView({
  target,
  preview,
  metadata,
  metadataError,
  hashBusy,
  row,
  sessionMarks,
  onComputeHash,
}: MetaViewProps) {
  const { timezone } = useTimezone();
  const { setMode } = useViewerRouteMode();
  const sessionNote = useSessionNote(noteKey(target.runId, target.ref));
  const note = sessionNote ?? (typeof row?.fields.note === "string" ? row.fields.note : "");
  const formatTime = (value: number | string | undefined) => {
    const reading = evidenceTime(value ?? null, timezone);
    return reading ? reading.text : value === undefined || value === "" ? "—" : String(value);
  };
  const directory = isDirectoryTarget(target, preview) || metadata?.is_directory === true;
  const sourceMissing = !directory && Boolean(target.sourcePath) && isSourceMissing(metadataError);
  const openHex = (offset: number) => {
    setViewerTarget({ ...target, highlight: { offset, length: 1 } }, row);
    setMode("hex");
  };
  /** A time of the record/file: the evidence format + kind chip + "타임라인 ±5분". */
  const time = (label: string, value: number | string | undefined | null, kind?: string) =>
    value === undefined || value === null || value === "" ? (
      "—"
    ) : (
      <TimeValue value={value} label={label} kind={kind} runId={target.runId} />
    );
  const hashes = metadata?.hashes || {};
  // 파일 섹션은 값이 있는 줄만 그린다: "—"로 채운 줄은 자리만 먹고 아무 사실도 말하지 않는다.
  const fileSize = metadata?.size ?? preview?.size;
  const fileMime = metadata?.mime_type ?? preview?.mime_type;
  const fileModified = metadata?.modified_at ?? preview?.modified_at;
  const previewStatus = preview?.viewer_metadata?.preview_status;
  const provenance = provenanceEntries(row);
  const ntfs = ntfsProvenance(row, formatTime);
  const ntfsHintId = useId();
  const layout = recordLayout(row);
  // "열로 표시" only on artifact rows of one kind (the grid can show that kind's fields as columns).
  const artifactKind = row?.ref.collection === "artifacts" ? row.ref.kind : undefined;
  const promotedFields = usePromotedFields(artifactKind);
  const gridKind = useGridLocalStore((s) =>
    s.route.collection.id === "artifacts" ? s.route.collection.kind : undefined,
  );
  const gridVisible = useGridLocalStore((s) => s.visibleColumnIds);
  const visibleIds = gridKind === artifactKind ? gridVisible : null;
  const filterTypes = useFilterStore((s) => s.filters.types);
  const defaultHeaders = useMemo(
    () => defaultFieldHeaders(artifactKind, visibleIds, filterTypes),
    [artifactKind, visibleIds, filterTypes],
  );
  const promoted = useMemo(
    () => ({ ...promotedFields, defaults: defaultHeaders }),
    [promotedFields, defaultHeaders],
  );
  const hasRecord =
    layout.core.length + layout.provenance.length + layout.other.length + layout.governance.length > 0 ||
    layout.table !== null;
  const isArtifact = row?.ref.collection === "artifacts";
  return (
    <div className="meta-view">
      <RecordBanners row={row} />
      {sourceMissing ? (
        <p className="meta-notice" role="alert" data-testid="source-missing">
          소스를 찾을 수 없습니다 — 원본 경로: <span className="mono viewer-break">{target.sourcePath}</span>
        </p>
      ) : null}
      {directory ? (
        <p className="meta-notice" data-testid="directory-info">
          디렉터리입니다 — 미리보기와 해시가 없습니다. 디렉터리 안의 파일을 선택하세요. 경로:{" "}
          <span className="mono viewer-break">{target.sourcePath}</span>
        </p>
      ) : null}
      {hasRecord ? (
        <RecordSection
          key={`record:${row?.rowKey ?? locatorText(target)}`}
          row={row}
          layout={layout}
          runId={target.runId}
          columns={artifactKind ? promoted : undefined}
        />
      ) : null}
      <CrossCaseSection row={row} runId={target.runId} />
      <section aria-label="출처">
        <h3 className="viewer-subtitle">출처</h3>
        <dl className="viewer-dl">
          <dt>처리 작업</dt>
          <dd className="mono">{target.runId}</dd>
          <dt>위치(locator)</dt>
          <dd className="mono viewer-break">{locatorText(target)}</dd>
          {target.ref.caseDbId !== undefined ? (
            <>
              <dt>케이스 DB ID</dt>
              <dd>{target.ref.caseDbId}</dd>
            </>
          ) : null}
          {provenance.map(([key, value]) => (
            <Fragment key={key}>
              <dt>{key}</dt>
              <dd className="viewer-break">{value}</dd>
            </Fragment>
          ))}
          {row?.timestamp ? (
            <>
              <dt>행 시각</dt>
              <dd>{time("행 시각", row.timestamp)}</dd>
            </>
          ) : null}
          {ntfs
            ? ntfs.entries.map(([key, value]) => (
                <Fragment key={key}>
                  <dt>{key}</dt>
                  <dd className="viewer-break">{value}</dd>
                </Fragment>
              ))
            : null}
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
        <dl className="viewer-dl">
          <dt>경로</dt>
          <dd className="mono viewer-break">{target.sourcePath ?? "원본 경로 없음(파생 항목)"}</dd>
          {preview?.container_path ? (
            <>
              <dt>컨테이너</dt>
              <dd className="mono viewer-break">{preview.container_path}</dd>
            </>
          ) : null}
          {typeof fileSize === "number" ? (
            <>
              <dt>크기</dt>
              <dd>{`${fileSize.toLocaleString("ko-KR")}바이트`}</dd>
            </>
          ) : null}
          {fileMime ? (
            <>
              <dt>MIME</dt>
              <dd>{fileMime}</dd>
            </>
          ) : null}
          {fileModified ? (
            <>
              <dt>수정 시각</dt>
              <dd>{time("수정 시각", fileModified, "modified")}</dd>
            </>
          ) : null}
          {metadata?.created_at ? (
            <>
              <dt>생성 시각</dt>
              <dd>{time("생성 시각", metadata.created_at, "created")}</dd>
            </>
          ) : null}
        </dl>
        {metadataError ? (
          <p className="viewer-error">메타데이터를 불러오지 못했습니다: {metadataError}</p>
        ) : null}
      </section>
      {target.sourcePath ? (
        <section aria-label={isArtifact ? "컨테이너 파일 해시" : "파일 해시"}>
          <h3 className="viewer-subtitle">{isArtifact ? "컨테이너 파일 해시" : "파일 해시"}</h3>
          {hashes.sha256 ? (
            <dl className="viewer-dl">
              <dt>SHA-256</dt>
              <dd className="meta-hash-dd">
                <HashValue value={hashes.sha256} label="SHA-256" />
              </dd>
              <dt>SHA-1</dt>
              <dd className="meta-hash-dd">
                {hashes.sha1 ? <HashValue value={hashes.sha1} label="SHA-1" /> : "—"}
              </dd>
              <dt>MD5</dt>
              <dd className="meta-hash-dd">
                {hashes.md5 ? <HashValue value={hashes.md5} label="MD5" /> : "—"}
              </dd>
            </dl>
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
            <p className="viewer-note">ZIP 내부 항목의 해시는 컨테이너(ZIP) 파일 기준입니다.</p>
          ) : null}
        </section>
      ) : null}
      <details
        className="viewer-details"
        data-testid="viewer-validation"
        key={`validation:${locatorText(target)}`}
      >
        <summary>검증 상태</summary>
        <dl className="viewer-dl">
          {previewStatus ? (
            <>
              <dt>미리보기</dt>
              <dd>
                {PREVIEW_STATUS[previewStatus] ?? previewStatus}
                {preview?.viewer_metadata?.parser ? ` (${preview.viewer_metadata.parser})` : ""}
              </dd>
            </>
          ) : null}
          <dt>해시 상태</dt>
          <dd>{metadata?.hash_status === "computed" ? "계산됨" : "미계산"}</dd>
        </dl>
        {preview?.viewer_limitations?.length ? (
          <details className="viewer-details">
            <summary>뷰어 한계 {preview.viewer_limitations.length}건</summary>
            <ul>
              {preview.viewer_limitations.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </details>
        ) : null}
      </details>
      <section aria-label="리뷰 상태">
        <h3 className="viewer-subtitle">리뷰</h3>
        <dl className="viewer-dl">
          <dt>상태</dt>
          <dd>{row?.reviewStatus ? REVIEW_LABELS[row.reviewStatus] : "미검토"}</dd>
          {row?.tags.length ? (
            <>
              <dt>태그</dt>
              <dd>{row.tags.join(", ")}</dd>
            </>
          ) : null}
          {note ? (
            <>
              <dt>메모</dt>
              <dd className="viewer-break" data-testid="meta-note">
                {note}
              </dd>
            </>
          ) : null}
          {sessionMarks.length ? (
            <>
              <dt>이번 세션 표시</dt>
              <dd>{sessionMarks.join(", ")}</dd>
            </>
          ) : null}
        </dl>
      </section>
      {/* U-F8 fixed tail: the same seven evidence facts on every row, "없음" with a reason. */}
      <EvidenceTail target={target} row={row} onOpenHex={openHex} />
      <GovernanceSection layout={layout} row={row} runId={target.runId} />
    </div>
  );
}
