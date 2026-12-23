import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { getReviewCounts } from "../../api/caseDb";
import { getCaseNotes } from "../../api/dashboard";
import { getReportTemplates } from "../../api/reports";
import { fetchWhoami } from "../../api/support";
import { pushToast } from "../../components/toastStore";
import { useReviewerName } from "../review/author";
import { caseLinkOf } from "./caseLink";
import { ErrorText } from "./ErrorText";
import {
  DEFAULT_REPORT_TEMPLATE,
  EXPERT_REPORT_TEMPLATE,
  exportDisabledReason,
  performExport,
  REPORT_ACTION,
  type ReportFormat,
} from "./exports";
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
  const reviewer = useReviewerName((s) => s.name);
  const names = useQuery({
    queryKey: ["report-investigator", runId],
    queryFn: async () => {
      const [notes, who] = await Promise.all([
        getCaseNotes(runId as string).catch(() => null),
        fetchWhoami().catch(() => null),
      ]);
      return notes?.examiner || who?.actor || "";
    },
    enabled: Boolean(runId),
    retry: false,
  });
  const [typed, setInvestigator] = useState<string | null>(null);
  // Whoever the case names, else whoever the marks of this console are recorded under.
  const investigator = typed ?? (caseLinkOf(runId)?.examiner || names.data || reviewer);
  const [organization, setOrganization] = useState(() => caseLinkOf(runId)?.organization ?? "");
  const [requester, setRequester] = useState(() => caseLinkOf(runId)?.requester ?? "");
  const [template, setTemplate] = useState(DEFAULT_REPORT_TEMPLATE);
  const templates = useQuery({
    queryKey: ["report-templates"],
    queryFn: getReportTemplates,
    retry: false,
    staleTime: Number.POSITIVE_INFINITY,
  });
  const chosen = templates.data?.find((item) => item.id === template);
  const expert = template === EXPERT_REPORT_TEMPLATE;
  const counts = useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId as string),
    enabled: Boolean(runId),
    retry: false,
  });
  const exportMutation = useMutation({
    mutationFn: () =>
      performExport("case-report", runId as string, {
        format,
        template,
        meta: { title, caseNumber, investigator, ...(expert ? { organization, requester } : {}) },
      }),
    onSuccess: (name) => {
      onNotice?.(`${name} 내려받기를 요청했습니다.`);
      onClose();
    },
    onError: (error) => {
      pushToast(`내보내기 실패: ${error instanceof Error ? error.message : "알 수 없는 오류"}`, "error");
    },
  });
  const reason =
    exportDisabledReason(REPORT_ACTION, {
      runId,
      runIsActive,
      reportCandidates: counts.data?.report_candidates,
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
        보고서 포함 {counts.data ? `${counts.data.report_candidates.toLocaleString("ko-KR")}건` : "확인 중"}
      </p>
      <div className="case-field">
        <label className="case-label" htmlFor="report-template">
          보고서 양식
        </label>
        <select
          id="report-template"
          value={template}
          aria-describedby={chosen ? "report-template-limits" : undefined}
          onChange={(e) => setTemplate(e.target.value)}
        >
          {(templates.data ?? [{ id: DEFAULT_REPORT_TEMPLATE, name: "법률 검토용" }]).map((item) => (
            <option key={item.id} value={item.id}>
              {item.name}
            </option>
          ))}
        </select>
        {chosen ? (
          <div id="report-template-limits" className="case-help" data-testid="report-template-limits">
            {chosen.scope}
            <ul>
              {chosen.limits.map((limit) => (
                <li key={limit}>{limit}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
      <div className="case-field">
        <label className="case-label" htmlFor="report-format">
          파일 형식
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
          {expert ? "감정인 (선택)" : "분석관 (선택)"}
        </label>
        <input
          id="report-investigator"
          type="text"
          value={investigator}
          onChange={(e) => setInvestigator(e.target.value)}
        />
      </div>
      {expert ? (
        <>
          <div className="case-field">
            <label className="case-label" htmlFor="report-organization">
              감정기관 (선택)
            </label>
            <input
              id="report-organization"
              type="text"
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
            />
          </div>
          <div className="case-field">
            <label className="case-label" htmlFor="report-requester">
              의뢰기관 (선택)
            </label>
            <input
              id="report-requester"
              type="text"
              value={requester}
              onChange={(e) => setRequester(e.target.value)}
            />
          </div>
        </>
      ) : null}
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
