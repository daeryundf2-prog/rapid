import { api } from "./client";

export type SelectionFormat = "xlsx" | "csv" | "html" | "json";

/** `POST /api/runs/{id}/selection-export` body. */
export interface SelectionExportBody {
  rows: Array<{ collection: string; kind: string; locator: string }>;
  format: SelectionFormat;
  include_files: boolean;
}

export interface SelectionExportResult {
  name: string;
  row_count: number;
  unread_row_count: number;
  file_count: number;
  left_out: Array<{ reason: string; count: number }>;
  hash_mismatch_count: number;
  download_url: string;
}

export interface SelectionExportJob {
  export_id: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  error: string | null;
  progress: { message: string; percent: number | null };
  /** Empty until the job is completed. */
  summary: Partial<SelectionExportResult>;
}

/** WHY: `MAX_SELECTED_ROWS` of the request schema. */
export const SELECTION_EXPORT_MAX_ROWS = 50_000;

const base = (runId: string) => `/api/runs/${encodeURIComponent(runId)}/selection-export`;

export function startSelectionExport(runId: string, body: SelectionExportBody): Promise<SelectionExportJob> {
  return api<SelectionExportJob>(base(runId), { method: "POST", body: JSON.stringify(body) });
}

export function getSelectionExport(runId: string, exportId: string): Promise<SelectionExportJob> {
  return api<SelectionExportJob>(`${base(runId)}/${encodeURIComponent(exportId)}`);
}

export function cancelSelectionExport(runId: string, exportId: string): Promise<SelectionExportJob> {
  return api<SelectionExportJob>(`${base(runId)}/${encodeURIComponent(exportId)}/cancel`, { method: "POST" });
}
