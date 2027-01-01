import { REPORT_MAX_ITEMS } from "../contracts/report";
import { api, downloadFile } from "./client";

const run = (runId: string) => `/api/runs/${encodeURIComponent(runId)}`;

/** `POST /api/runs/{id}/case-report` — `CaseReportCreateRequest`. */
export interface CaseReportBody {
  template?: string;
  title?: string | null;
  case_number?: string | null;
  investigator?: string | null;
  organization?: string | null;
  requester?: string | null;
  scope?: string | null;
  conclusion?: string | null;
  include_all?: boolean;
  max_items?: number;
}

export function createCaseReport(runId: string, body: CaseReportBody = {}) {
  return api<{ report_path: string; exports: Record<string, unknown> }>(`${run(runId)}/case-report`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export interface ReportTemplate {
  id: string;
  name: string;
  scope: string;
  limits: string[];
}

export async function getReportTemplates(): Promise<ReportTemplate[]> {
  return (await api<{ templates: ReportTemplate[] }>("/api/case-report/templates")).templates;
}

export const caseReportFile = (runId: string, format?: string) =>
  `${run(runId)}/case-report/file${format ? `/${format}` : ""}`;

/** `POST /api/runs/{id}/reviewer-bundle` — `ReviewerBundleCreateRequest`. */
export function createReviewerBundle(
  runId: string,
  body: { title?: string | null; include_all?: boolean; max_items?: number } = {},
) {
  return api<Record<string, unknown>>(`${run(runId)}/reviewer-bundle`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export const reviewerBundleFile = (runId: string) => `${run(runId)}/reviewer-bundle/file`;

export function getSubmissionManifest(runId: string, includeAll = false, maxItems = REPORT_MAX_ITEMS) {
  return api<Record<string, unknown>>(
    `${run(runId)}/submission-manifest?include_all=${includeAll}&max_items=${maxItems}`,
  );
}

export const submissionManifestFile = (runId: string) => `${run(runId)}/submission-manifest/file`;

export function getValidationPackage(runId: string) {
  return api<Record<string, unknown>>(`${run(runId)}/validation-package`);
}

export const validationPackageFile = (runId: string) => `${run(runId)}/validation-package/file`;

export type ArtifactExportFormat = "xlsx" | "csv" | "json";

// WHY: the workbook export job runs in the background now (N18 evidence: a ~1M-row export blocked the request); poll with getArtifactExportStatus.
export function createArtifactExport(runId: string, format: ArtifactExportFormat) {
  return api<Record<string, unknown>>(`${run(runId)}/artifact-export?format=${format}`, { method: "POST" });
}

export interface ArtifactExportStatus {
  status: "none" | "queued" | "running" | "completed" | "failed" | "cancelled" | string;
  error?: string | null;
  progress?: { done: number; total: number | null; unit: string; message: string; percent: number | null };
}

export function getArtifactExportStatus(runId: string) {
  return api<ArtifactExportStatus>(`${run(runId)}/artifact-export/status`);
}

export const artifactExportFile = (runId: string) => `${run(runId)}/artifact-export/file`;

export { downloadFile };
