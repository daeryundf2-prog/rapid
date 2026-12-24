import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { getReviewCounts } from "../../api/caseDb";
import { pushToast } from "../../components/toastStore";
import { caseLinkOf } from "./caseLink";
import { ErrorText } from "./ErrorText";
import { exportDisabledReason, performExport, REPORT_ACTION, type ReportFormat } from "./exports";
import { Modal } from "./Modal";
import { ReasonButton } from "./ReasonButton";

const FORMATS: Array<{ id: ReportFormat; label: string }> = [
  { id: "html", label: "HTML" },
  { id: "docx", label: "Word (docx)" },
  { id: "pdf", label: "PDF" },
  { id: "md", label: "Markdown" },
];

export function ReportDialog({
  runId,
  runIsActive,
  onClose,
  onNotice,
}: {
  runId: string | null;
  runIsActive: boolean;
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const [format, setFormat] = useState<ReportFormat>("html");
  const [title, setTitle] = useState("");
  // A case run pre-fills 사건 번호 and 분석자 from its case (AXIOM adoption E1).
  const [caseNumber, setCaseNumber] = useState(() => caseLinkOf(runId)?.caseNumber ?? "");
  const [investigator, setInvestigator] = useState(() => caseLinkOf(runId)?.examiner ?? "");
  const counts = useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId as string),
    enabled: Boolean(runId),
    retry: false,
  });
  const shown = useRef(true);
  useEffect(() => {
    shown.current = true;
    return () => {
      shown.current = false;
    };
  }, []);
  const exportMutation = useMutation({
    mutationFn: () =>
      performExport("case-report", runId as string, { format, meta: { title, caseNumber, investigator } }),
    onSuccess: (name) => onNotice?.(`${name} 내려받기를 요청했습니다.`),
    onError: (error) => {
      // WHY: the open dialog shows the failure itself; an evidence report that fails after the dialog was closed has only the toast.
      if (shown.current) return;
      pushToast(`내보내기 실패: ${error instanceof Error ? error.message : "알 수 없는 오류"}`, "error");
    },
  });
  const reason =
    exportDisabledReason(REPORT_ACTION, {
      runId,
      runIsActive,
      reportCandidates: counts.isError ? undefined : counts.data?.report_candidates,
    }) ?? (exportMutation.isPending ? "내보내는 중입니다" : undefined);

  return (
    <Modal
      title="보고서 내보내기"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            취소
          </button>
          <ReasonButton
            className="button primary roomy"
            reason={reason}
            data-testid="export-submit"
            onClick={() => exportMutation.mutate()}
          >
            내보내기
          </ReasonButton>
        </>
      }
    >
      <p className="case-help">
        보고서 포함{" "}
        {counts.isError
          ? `확인 못 함: ${counts.error.message}`
          : counts.data
            ? `${counts.data.report_candidates.toLocaleString("ko-KR")}건`
            : "확인 중"}
        {counts.isError ? (
          <>
            {" "}
            <button
              type="button"
              className="button"
              disabled={counts.isFetching}
              onClick={() => void counts.refetch()}
            >
              다시 확인
            </button>
          </>
        ) : null}
      </p>
      <div className="case-field">
        <label className="case-label" htmlFor="report-format">
          보고서 형식
        </label>
        <select id="report-format" value={format} onChange={(e) => setFormat(e.target.value as ReportFormat)}>
          {FORMATS.map((f) => (
            <option key={f.id} value={f.id}>
              {f.label}
            </option>
          ))}
        </select>
      </div>
      <div className="case-field">
        <label className="case-label" htmlFor="report-title">
          보고서 제목 (선택)
        </label>
        <input id="report-title" type="text" value={title} onChange={(e) => setTitle(e.target.value)} />
      </div>
      <div className="case-field">
        <label className="case-label" htmlFor="report-case-number">
          사건 번호 (선택)
        </label>
        <input
          id="report-case-number"
          type="text"
          value={caseNumber}
          onChange={(e) => setCaseNumber(e.target.value)}
        />
      </div>
      <div className="case-field">
        <label className="case-label" htmlFor="report-investigator">
          분석관 (선택)
        </label>
        <input
          id="report-investigator"
          type="text"
          value={investigator}
          onChange={(e) => setInvestigator(e.target.value)}
        />
      </div>
      {exportMutation.isPending ? (
        <div className="case-help" role="progressbar" aria-label="내보내기 진행 중">
          파일을 준비하는 중입니다.
          <span className="skeleton" aria-hidden="true" />
        </div>
      ) : null}
      {exportMutation.error && (
        <ErrorText>
          {exportMutation.error instanceof Error ? exportMutation.error.message : "내보내지 못했습니다."}
        </ErrorText>
      )}
    </Modal>
  );
}
