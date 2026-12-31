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
  type ReportMeta,
} from "./exports";
import { Modal } from "./Modal";
import { ReasonButton } from "./ReasonButton";

const FORMATS: Array<{ id: ReportFormat; label: string }> = [
  { id: "pdf", label: "PDF" },
  { id: "docx", label: "Word (docx)" },
  { id: "html", label: "HTML" },
  { id: "md", label: "Markdown" },
  { id: "xlsx", label: "Excel (원본 파일 목록만)" },
];

interface CoverField {
  key: keyof ReportMeta;
  label: string;
  expertLabel?: string;
}

const COVER_FIELDS: CoverField[] = [
  { key: "title", label: "보고서 제목", expertLabel: "사건명" },
  { key: "caseNumber", label: "사건 번호" },
  { key: "investigator", label: "분석관", expertLabel: "감정인" },
  { key: "organization", label: "소속", expertLabel: "감정 기관" },
  { key: "requester", label: "의뢰처" },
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
  const [format, setFormat] = useState<ReportFormat>("pdf");
  const [typed, setTyped] = useState<Partial<ReportMeta>>({});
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
  const link = caseLinkOf(runId);
  const meta: ReportMeta = {
    title: "",
    caseNumber: link?.caseNumber ?? "",
    investigator: link?.examiner || names.data || reviewer,
    organization: link?.organization ?? "",
    requester: link?.requester ?? "",
    ...typed,
  };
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
    mutationFn: () => performExport("case-report", runId as string, { format, template, meta }),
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
      <div className="case-pairs">
        <div className="case-field">
          <label className="case-label" htmlFor="report-format">
            파일 형식
          </label>
          <select
            id="report-format"
            value={format}
            onChange={(e) => setFormat(e.target.value as ReportFormat)}
          >
            {FORMATS.map((f) => (
              <option key={f.id} value={f.id}>
                {f.label}
              </option>
            ))}
          </select>
        </div>
        {COVER_FIELDS.map(({ key, label, expertLabel }) => (
          <div className="case-field" key={key}>
            <label className="case-label" htmlFor={`report-${key}`}>
              {(expert && expertLabel) || label} (선택)
            </label>
            <input
              id={`report-${key}`}
              type="text"
              value={meta[key]}
              onChange={(e) => setTyped({ ...typed, [key]: e.target.value })}
            />
          </div>
        ))}
      </div>
      <p className="case-help">
        보고서를 만들면 보고한 항목의 원본 파일 정보를 담은 Excel 목록도 함께 만듭니다. 목록은 여기서 형식을
        Excel로 고르거나 내보내기 이력에서 받을 수 있습니다.
      </p>
      <p className="case-help">
        비워 둔 칸은 케이스에 적은 값으로 채우고, 없으면 손으로 적을 빈 줄로 남깁니다.{" "}
        {expert ? "감정인" : "분석관"} 칸은 검토한 사람의 이름으로 채웁니다.
      </p>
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
