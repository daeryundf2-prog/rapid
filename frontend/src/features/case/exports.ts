import { create } from "zustand";
import type { ArtifactExportFormat } from "../../api/reports";
import { KEY_MAP } from "../../contracts/command";
import { REPORT_MAX_ITEMS } from "../../contracts/report";
import { keyLabel } from "../../shortcuts";
import { emit, type OutputFormat, type OutputSource, outputDownloaded } from "../../telemetry/telemetry";
import { formatCount } from "../grid/gridUtils";
import { reviewWritesStored } from "../review/markVersions";

export type ExportKind =
  | "case-report"
  | "reviewer-bundle"
  | "submission-manifest"
  | "validation-package"
  | "artifact-export";

export interface ExportAction {
  kind: ExportKind;
  commandId: string;
  label: string;
  /** Needs at least one include-in-report row (plan 4.3: "보고 후보 0건"). */
  needsCandidates: boolean;
  audience: string;
  contents: string;
  file: string;
  format?: ArtifactExportFormat;
}

export const REPORT_ACTION: ExportAction = {
  kind: "case-report",
  commandId: "export.open",
  label: "보고서",
  needsCandidates: true,
  audience: "보고 수신자(검사·수사관)",
  contents: "보고서에 포함한 항목과 근거, 그 항목의 원본 파일 목록",
  file: "PDF·Word·HTML·Markdown, 목록은 Excel",
};

export const OTHER_EXPORT_ACTIONS: ExportAction[] = [
  {
    kind: "reviewer-bundle",
    commandId: "export.reviewer-bundle",
    label: "리뷰어 번들",
    needsCandidates: true,
    audience: "다른 검수자",
    contents: "보고서 초안, 포함 항목의 경로·해시·검토 기록과 원본 파일 목록(Excel·CSV)",
    file: "ZIP",
  },
  {
    kind: "submission-manifest",
    commandId: "export.submission-manifest",
    label: "제출 매니페스트",
    needsCandidates: true,
    audience: "제출 담당자",
    contents: "제출하는 항목과 그 해시",
    file: "JSON",
  },
  {
    kind: "validation-package",
    commandId: "export.validation-package",
    label: "검증 패키지",
    needsCandidates: false,
    audience: "처리 검증 담당자",
    contents: "처리 과정·도구·해시 기록 (보고 항목이 없어도 만듦)",
    file: "JSON",
  },
  {
    kind: "artifact-export",
    commandId: "export.artifact-export",
    label: "전체 아티팩트",
    needsCandidates: false,
    audience: "제출·검토 담당자",
    contents:
      "모든 아티팩트와 그 원본 파일 정보를 유형별 시트로 (만든 파일의 해시 목록은 결과 폴더에 CSV로 남김)",
    file: "XLSX",
    format: "xlsx",
  },
  {
    kind: "artifact-export",
    commandId: "export.artifact-export-csv",
    label: "전체 아티팩트(CSV)",
    needsCandidates: false,
    audience: "다른 분석 도구",
    contents: "위와 같은 내용을 유형별 CSV 파일로",
    file: "CSV, 유형이 여럿이면 ZIP",
    format: "csv",
  },
  {
    kind: "artifact-export",
    commandId: "export.artifact-export-json",
    label: "전체 아티팩트(JSON)",
    needsCandidates: false,
    audience: "다른 분석 도구",
    contents: "위와 같은 내용을 한 JSON 파일로",
    file: "JSON",
    format: "json",
  },
];

export const BUNDLE_LIMIT =
  "리뷰어 번들에는 증거 파일이 없습니다. 해시로 확인되는 것은 만든 뒤 파일이 바뀌지 않았다는 것까지이며, 만든 사람은 증명하지 않습니다.";

export type ReportFormat = "md" | "html" | "docx" | "pdf" | "xlsx";

export interface ReportMeta {
  title: string;
  caseNumber: string;
  investigator: string;
  organization: string;
  requester: string;
}

export const DEFAULT_REPORT_TEMPLATE = "legal-handoff";
export const EXPERT_REPORT_TEMPLATE = "korean-expert";

export interface ExportOptions {
  format?: ReportFormat | ArtifactExportFormat;
  template?: string;
  meta?: Partial<ReportMeta>;
}

export const NO_CANDIDATES_REASON = `보고서에 포함한 항목이 0건입니다. 그리드에서 행에 포커스를 두고 ${keyLabel(KEY_MAP.markIncludeInReport)}, 또는 행의 ⋯ 메뉴 › ‘보고서 포함 표시’로 넣으세요`;

export function reportCapNotice(included: number | undefined): string | undefined {
  if (included === undefined || included <= REPORT_MAX_ITEMS) return undefined;
  return `보고서 포함 ${formatCount(included)}건은 한 번에 내보낼 수 없습니다. 한 번에 ${formatCount(REPORT_MAX_ITEMS)}건까지 들어가니 ${formatCount(included - REPORT_MAX_ITEMS)}건의 보고서 포함을 해제하세요`;
}

export function exportDisabledReason(
  action: ExportAction,
  state: { runId: string | null; runIsActive: boolean; reportCandidates: number | undefined },
): string | undefined {
  if (!state.runId) return "열린 케이스가 없습니다";
  if (state.runIsActive) return "실행이 끝난 뒤에 내보낼 수 있습니다";
  if (action.needsCandidates && state.reportCandidates === 0) return NO_CANDIDATES_REASON;
  if (action.needsCandidates) return reportCapNotice(state.reportCandidates);
  return undefined;
}

// WHY: 내보내기 이력 lists the deliverables with their source records on the server; a finished export makes it read them again.
export const useExportCount = create<{
  count: number;
  last: { runId: string; kind: ExportKind; file: string } | null;
}>(() => ({ count: 0, last: null }));

// WHY: this event's schema (approved-p0.json event:output.downloaded) takes format/source, not the ExportKind/file name this feature uses internally, so these two map one to the other.
const OUTPUT_FORMAT_OF: Record<ExportKind, (format?: ExportOptions["format"]) => OutputFormat> = {
  "case-report": (format) => (format === "json" ? "other" : (format ?? "html")),
  "reviewer-bundle": () => "zip",
  "submission-manifest": () => "other",
  "validation-package": () => "other",
  "artifact-export": (format) => (format === "json" ? "other" : (format ?? "xlsx")),
};
const OUTPUT_SOURCE_OF: Record<ExportKind, OutputSource> = {
  "case-report": "report",
  "reviewer-bundle": "export",
  "submission-manifest": "export",
  "validation-package": "export",
  "artifact-export": "artifact_export",
};

const VERDICT_NOT_STORED =
  "방금 한 판정을 저장하지 못했습니다. 검토 보드에서 판정을 확인한 뒤 다시 내보내세요.";

export async function performExport(
  kind: ExportKind,
  runId: string,
  options: ExportOptions = {},
): Promise<string> {
  // WHY: evidence: the lists show a verdict from the key press on, but the server writes the report from the stored ones.
  if (!(await reviewWritesStored(runId))) throw new Error(VERDICT_NOT_STORED);
  const fileName = await runExport(kind, runId, options);
  useExportCount.setState((s) => ({ count: s.count + 1, last: { runId, kind, file: fileName } }));
  emit(outputDownloaded(OUTPUT_FORMAT_OF[kind](options.format), OUTPUT_SOURCE_OF[kind], runId));
  return fileName;
}

const ARTIFACT_EXPORT_POLL_MS = 400;
const ARTIFACT_EXPORT_POLL_TIMEOUT_MS = 60 * 60 * 1000;

// WHY: polls the artifact-export job status (N18 evidence: the export now runs in the background) until it is done.
async function waitForArtifactExport(
  runId: string,
  getArtifactExportStatus: (runId: string) => Promise<{ status: string; error?: string | null }>,
): Promise<void> {
  const deadline = Date.now() + ARTIFACT_EXPORT_POLL_TIMEOUT_MS;
  for (;;) {
    const status = await getArtifactExportStatus(runId);
    if (status.status === "completed") return;
    if (status.status === "failed" || status.status === "cancelled") {
      throw new Error(status.error || "아티팩트 내보내기가 실패했습니다");
    }
    if (Date.now() > deadline) throw new Error("아티팩트 내보내기가 시간 초과되었습니다");
    await new Promise((resolve) => setTimeout(resolve, ARTIFACT_EXPORT_POLL_MS));
  }
}

async function runExport(kind: ExportKind, runId: string, options: ExportOptions): Promise<string> {
  const {
    artifactExportFile,
    caseReportFile,
    createArtifactExport,
    createCaseReport,
    createReviewerBundle,
    downloadFile,
    getArtifactExportStatus,
    getSubmissionManifest,
    getValidationPackage,
    reviewerBundleFile,
    submissionManifestFile,
    validationPackageFile,
  } = await import("../../api/reports");
  switch (kind) {
    case "case-report": {
      const format = options.format ?? "html";
      const meta = options.meta ?? {};
      await createCaseReport(runId, {
        template: options.template ?? DEFAULT_REPORT_TEMPLATE,
        title: meta.title?.trim() || null,
        case_number: meta.caseNumber?.trim() || null,
        investigator: meta.investigator?.trim() || null,
        ...(meta.organization?.trim() ? { organization: meta.organization.trim() } : {}),
        ...(meta.requester?.trim() ? { requester: meta.requester.trim() } : {}),
        include_all: false,
        max_items: REPORT_MAX_ITEMS,
      });
      return downloadFile(caseReportFile(runId, format), `case-report.${format}`);
    }
    case "reviewer-bundle":
      await createReviewerBundle(runId, { include_all: false, max_items: REPORT_MAX_ITEMS });
      return downloadFile(
        `${reviewerBundleFile(runId)}?max_items=${REPORT_MAX_ITEMS}`,
        "reviewer-bundle.zip",
      );
    case "submission-manifest":
      await getSubmissionManifest(runId, false, REPORT_MAX_ITEMS);
      return downloadFile(
        `${submissionManifestFile(runId)}?max_items=${REPORT_MAX_ITEMS}`,
        "submission-manifest.json",
      );
    case "validation-package":
      await getValidationPackage(runId);
      return downloadFile(validationPackageFile(runId), "validation-package.json");
    case "artifact-export": {
      const format = options.format === "csv" || options.format === "json" ? options.format : "xlsx";
      await createArtifactExport(runId, format);
      await waitForArtifactExport(runId, getArtifactExportStatus);
      return downloadFile(artifactExportFile(runId), `artifact-export.${format}`);
    }
  }
}
