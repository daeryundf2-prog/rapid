import type { CaseEvidence } from "./cases";
import { api } from "./client";

const enc = encodeURIComponent;

export interface CaseFileLeftOut {
  name: string;
  reason: string;
}

export interface CaseFilePlan {
  size_bytes: number;
  file_count: number;
  runs: number;
  images: number;
  extracted_bytes: number;
  extracted_count: number;
  left_out: CaseFileLeftOut[];
  left_out_count: number;
  folder_evidence: number;
  folder_report_items: number;
  image_report_items: number;
  notes: number;
  suggested_path: string;
}

export interface CaseFileContents {
  case_number: string;
  name: string;
  created_at: string;
  actor: string;
  version: string;
  extracted_files: boolean;
  copies_left_out: { files: number; size: number; pictures: number; attachments: number };
  runs: number;
  evidence: number;
  images: number;
  left_out: CaseFileLeftOut[];
  left_out_count: number;
  size_bytes: number;
  file_bytes: number;
  folder: string;
  free_bytes: number;
  same_number: boolean;
}

export interface CaseFileMove {
  id?: string;
  kind?: "export" | "import";
  status: "idle" | "running" | "completed" | "failed" | "cancelled";
  phase?: string;
  done_bytes?: number;
  total_bytes?: number;
  remaining_seconds?: number | null;
  error?: string;
  /** WHY: evidence: this was no wish of the examiner: the program cleared up after it had been stopped in the middle. */
  after_a_stop?: boolean;
  result?: {
    path?: string;
    size?: number;
    sha256: string;
    case_id?: string;
    run_ids?: string[];
    case_number?: string;
    images?: number;
    pictures_left_out?: number;
    attachments_left_out?: number;
    /** WHY: provenance: what differs between an image that went along and the one that was processed. */
    notes?: string[];
  };
}

type Moved = Promise<{ move: CaseFileMove }>;
const post = (body: unknown) => ({ method: "POST", body: JSON.stringify(body) });

export const planCaseFile = (caseId: string, extracted: boolean, images: boolean) =>
  api<CaseFilePlan>(`/api/cases/${enc(caseId)}/file?extracted=${extracted}&images=${images}`);

export const exportCaseFile = (
  caseId: string,
  body: { path: string; extracted: boolean; images: boolean },
): Moved => api(`/api/cases/${enc(caseId)}/file`, post(body));

export const inspectCaseFile = (path: string) =>
  api<CaseFileContents>("/api/case-files/inspect", post({ path }));

export const importCaseFile = (body: { path: string; folder: string; expected_sha256: string }): Moved =>
  api("/api/case-files/import", post(body));

export const currentCaseFile = (): Moved => api("/api/case-files/current");

export const cancelCaseFile = (): Moved => api("/api/case-files/current", { method: "DELETE" });

export async function placeEvidence(
  caseId: string,
  citationId: string,
  path: string,
  confirmed: boolean,
): Promise<CaseEvidence> {
  const url = `/api/cases/${enc(caseId)}/evidence/${enc(citationId)}/place`;
  return (await api<{ evidence: CaseEvidence }>(url, post({ path, confirmed }))).evidence;
}
