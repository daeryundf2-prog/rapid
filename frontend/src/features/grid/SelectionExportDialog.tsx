import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState } from "react";
import { announce } from "../../a11y";
import { downloadFile } from "../../api/client";
import {
  cancelSelectionExport,
  getSelectionExport,
  SELECTION_EXPORT_MAX_ROWS,
  type SelectionExportResult,
  type SelectionFormat,
  startSelectionExport,
} from "../../api/selectionExport";
import type { GridRow } from "../../contracts/collection";
import { emit, outputDownloaded } from "../../telemetry/telemetry";
import { ErrorText } from "../case/ErrorText";
import { useExportCount } from "../case/exports";
import { Modal } from "../case/Modal";
import { messageOf } from "../case/messageOf";
import { ReasonButton } from "../case/ReasonButton";
import { formatCount } from "./gridUtils";
import { exportTargetOf } from "./reviewActions";

const FORMATS: ReadonlyArray<{ id: SelectionFormat; label: string; use: string }> = [
  { id: "xlsx", label: "엑셀 (XLSX)", use: "엑셀에서 열어 정렬하고 거를 때 씁니다." },
  { id: "csv", label: "CSV", use: "다른 프로그램에 넣을 때 씁니다. 엑셀에서도 한글이 그대로 보입니다." },
  { id: "html", label: "HTML", use: "항목마다 표 하나로 적습니다. 브라우저에서 읽거나 인쇄할 때 씁니다." },
  { id: "json", label: "JSON", use: "스크립트로 처리할 때 씁니다." },
];
const POLL_MS = 500;

export interface SelectionExportRequest {
  rows: GridRow[];
  /** Ticked rows that are not in the list on screen. */
  unlisted: number;
}

function useExportJob(runId: string) {
  const [exportId, setExportId] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["selection-export", runId, exportId],
    queryFn: () => getSelectionExport(runId, exportId as string),
    enabled: exportId !== null,
    refetchInterval: (state) => {
      const status = state.state.data?.status;
      return !status || status === "queued" || status === "running" ? POLL_MS : false;
    },
  });
  return { exportId, setExportId, job: query.data, error: query.error };
}

export function SelectionExportDialog({
  runId,
  rows,
  unlisted,
  onClose,
}: SelectionExportRequest & { runId: string; onClose: () => void }) {
  const [format, setFormat] = useState<SelectionFormat>("xlsx");
  const [includeFiles, setIncludeFiles] = useState(false);
  const group = useId();
  const targets = rows.map(exportTargetOf).filter((target) => target !== null);
  const unplaced = rows.length - targets.length;
  const hasFiles = rows.some((row) => row.sourcePath);
  const readsFiles = includeFiles || targets.some((t) => t.collection === "files" || t.collection === "docs");
  const { exportId, setExportId, job, error } = useExportJob(runId);
  const start = useMutation({
    mutationFn: () => startSelectionExport(runId, { rows: targets, format, include_files: includeFiles }),
    onSuccess: (started) => setExportId(started.export_id),
  });
  const cancel = useMutation({ mutationFn: () => cancelSelectionExport(runId, exportId as string) });
  const result = job?.status === "completed" ? (job.summary as SelectionExportResult) : undefined;
  const failure = start.error ?? error ?? (job?.status === "failed" ? new Error(job.error ?? "") : null);
  const working =
    start.isPending || (exportId !== null && !result && !failure && job?.status !== "cancelled");
  const download = useMutation({
    mutationFn: (made: SelectionExportResult) =>
      downloadFile(made.download_url, `${made.name}.${includeFiles ? "zip" : format}`),
    onSuccess: () =>
      emit(outputDownloaded(includeFiles ? "zip" : format === "json" ? "other" : format, "export", runId)),
  });

  const { mutate: save } = download;
  const saved = useRef<string | null>(null);
  useEffect(() => {
    if (!result || saved.current === result.name) return;
    saved.current = result.name;
    announce(`${formatCount(result.row_count)}건을 내보냈습니다`);
    useExportCount.setState((s) => ({ count: s.count + 1 }));
    save(result);
  }, [result, save]);
  const cancelled = job?.status === "cancelled";
  useEffect(() => {
    if (cancelled) announce("내보내기를 취소했습니다");
  }, [cancelled]);

  const reason =
    targets.length === 0
      ? "내보낼 수 있는 행이 없습니다"
      : targets.length > SELECTION_EXPORT_MAX_ROWS
        ? `한 번에 ${formatCount(SELECTION_EXPORT_MAX_ROWS)}건까지 내보낼 수 있습니다`
        : undefined;
  return (
    <Modal
      title="선택 항목 내보내기"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            닫기
          </button>
          {working ? (
            <button
              type="button"
              className="button roomy"
              disabled={!exportId || cancel.isPending}
              onClick={() => cancel.mutate()}
            >
              내보내기 취소
            </button>
          ) : result ? (
            <button type="button" className="button primary roomy" onClick={() => download.mutate(result)}>
              다시 내려받기
            </button>
          ) : (
            <ReasonButton
              className="button primary roomy"
              reason={reason}
              data-testid="selection-export-start"
              onClick={() => start.mutate()}
            >
              내보내기
            </ReasonButton>
          )}
        </>
      }
    >
      {working ? (
        <div className="case-field" data-testid="selection-export-progress">
          <span>{job?.progress.message || "내보내기를 준비하는 중"}</span>
          <progress
            className="selection-export-progress"
            aria-label="내보내기 진행률"
            max={100}
            value={job?.progress.percent ?? undefined}
          />
          <p className="case-help">창을 닫아도 계속됩니다. 끝나면 내보내기 이력에서 받을 수 있습니다.</p>
        </div>
      ) : result ? (
        <ExportResult result={result} />
      ) : (
        <>
          <p>
            선택한 {formatCount(targets.length)}건을 원본 파일 정보와 함께 저장합니다. 증거 번호와 이름, 원본
            전체 경로, 크기, 시각, 해시, 삭제 여부가 들어갑니다.
          </p>
          {unlisted > 0 ? (
            <p className="case-output-check" data-level="warn">
              선택한 행 가운데 {formatCount(unlisted)}건은 지금 목록에 없어 빠집니다. 목록 조건을 풀거나
              스크롤해 불러온 뒤 다시 여세요.
            </p>
          ) : null}
          {unplaced > 0 ? (
            <p className="case-output-check" data-level="warn">
              {formatCount(unplaced)}건은 처리 결과에서 위치를 찾을 수 없는 행이라 빠집니다.
            </p>
          ) : null}
          <fieldset className="case-field">
            <legend>파일 형식</legend>
            <div className="case-radio-group">
              {FORMATS.map((item) => (
                <label key={item.id} className="case-option">
                  <input
                    type="radio"
                    name={group}
                    value={item.id}
                    checked={format === item.id}
                    onChange={() => setFormat(item.id)}
                  />
                  {item.label}
                </label>
              ))}
            </div>
            <p className="case-help">{FORMATS.find((item) => item.id === format)?.use}</p>
          </fieldset>
          <div className="case-field">
            <label className="case-option">
              <input
                type="checkbox"
                checked={includeFiles}
                disabled={!hasFiles}
                onChange={(event) => setIncludeFiles(event.target.checked)}
              />
              원본 파일도 함께 넣기 (ZIP)
            </label>
            <p className="case-help">
              {hasFiles
                ? "목록과 원본 파일의 사본을 ZIP 하나로 저장합니다. 암호나 복구 키가 든 파일은 넣지 않습니다."
                : "선택한 행에 원본 파일 경로가 없습니다."}
            </p>
          </div>
          <p className="case-help">
            {readsFiles
              ? "원본 파일을 읽어 해시를 새로 계산하고, 처리할 때 기록한 해시와 비교합니다."
              : "해시는 처리할 때 기록한 값만 적습니다."}
          </p>
          {cancelled ? <p className="case-help">내보내기를 취소했습니다.</p> : null}
        </>
      )}
      {failure || download.error || cancel.error ? (
        <ErrorText>내보내지 못했습니다. {messageOf(failure ?? download.error ?? cancel.error)}</ErrorText>
      ) : null}
    </Modal>
  );
}

function ExportResult({ result }: { result: SelectionExportResult }) {
  return (
    <div className="case-form" data-testid="selection-export-done">
      <p>
        {formatCount(result.row_count)}건을 저장했습니다.
        {result.file_count > 0 ? ` 원본 파일 ${formatCount(result.file_count)}개를 함께 넣었습니다.` : ""}
      </p>
      {result.hash_mismatch_count > 0 ? (
        <p className="case-output-check" data-level="warn">
          파일 {formatCount(result.hash_mismatch_count)}개의 해시가 처리할 때 기록한 값과 다릅니다. 목록의 ‘두
          해시 비교’ 열을 확인하세요.
        </p>
      ) : null}
      {result.unread_row_count > 0 ? (
        <p className="case-output-check" data-level="warn">
          {formatCount(result.unread_row_count)}건은 처리 결과에서 읽지 못해 ‘읽지 못함’으로 적었습니다.
        </p>
      ) : null}
      {result.left_out.length > 0 ? (
        <div className="case-output-check" data-level="warn">
          넣지 못한 원본 파일
          <ul>
            {result.left_out.map(({ reason, count }) => (
              <li key={reason}>
                {reason}: {formatCount(count)}개
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <p className="case-help">검토·보고 화면의 내보내기 이력에서 다시 받을 수 있습니다.</p>
    </div>
  );
}
