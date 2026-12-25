import { ApiError, api } from "./client";

const enc = encodeURIComponent;

export type HashListLabel = "known-good" | "known-bad" | "custom";

export interface HashList {
  id: string;
  name: string;
  label: HashListLabel;
  count: number;
  count_by_algorithm: Record<string, number>;
  format: string;
  created_at: string;
  uploaded_by?: string | null;
  rejected_count: number;
}

export interface RejectedLine {
  line: number;
  reason: string;
  text?: string;
}

export interface UploadedHashList extends HashList {
  rejected_lines: RejectedLine[];
}

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const NAME_MAX = 200;
const TOO_LARGE = "파일이 너무 큽니다. 한 번에 50 MB까지 올릴 수 있습니다. 여러 파일로 나누어 올리세요.";
const NO_HASH =
  "파일에서 해시를 찾지 못했습니다. MD5(32자), SHA-1(40자), SHA-256(64자) 값이 줄마다 있거나 CSV의 해시 열에 있어야 합니다.";
const NOT_TEXT =
  "텍스트 파일이 아닙니다. 압축은 풀고, 엑셀 파일은 CSV로, 메모장에서는 UTF-8로 저장한 뒤 올리세요.";
const NOT_SENT = "파일을 올리지 못했습니다. 파일을 다시 고르고 서버 연결을 확인하세요.";

export async function listHashLists(signal?: AbortSignal): Promise<HashList[]> {
  return (await api<{ hash_sets: HashList[] }>("/api/hash-sets", { signal })).hash_sets;
}

export async function uploadHashList(
  file: File,
  name: string,
  label: HashListLabel,
): Promise<UploadedHashList> {
  if (file.size > MAX_UPLOAD_BYTES) throw new Error(TOO_LARGE);
  const params = new URLSearchParams({ name, label, filename: file.name.slice(-NAME_MAX) });
  try {
    return await api<UploadedHashList>(`/api/hash-sets?${params}`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: file,
    });
  } catch (error) {
    throw new Error(uploadErrorText(error));
  }
}

function uploadErrorText(error: unknown): string {
  if (!(error instanceof ApiError)) return NOT_SENT;
  if (error.status === 413) return TOO_LARGE;
  if (error.message.includes("유효한 해시가 없습니다")) return NO_HASH;
  if (error.message.includes("텍스트가 아닙니다")) return NOT_TEXT;
  return error.message;
}

export function deleteHashList(id: string): Promise<unknown> {
  return api(`/api/hash-sets/${enc(id)}`, { method: "DELETE" });
}

export interface FileHashCoverage {
  files: number;
  withoutHash: number;
}

interface FilesSummary {
  candidate_count?: number | null;
  inventory_count?: number | null;
  hashed_candidate_count?: number | null;
}

export async function getFileHashCoverage(
  runId: string,
  signal?: AbortSignal,
): Promise<FileHashCoverage | null> {
  const { summary } = await api<{ summary?: FilesSummary }>(
    `/api/runs/${enc(runId)}/files?offset=0&limit=1`,
    { signal },
  );
  if (typeof summary?.candidate_count !== "number" || typeof summary.hashed_candidate_count !== "number") {
    return null;
  }
  const files = summary.candidate_count + (summary.inventory_count ?? 0);
  return { files, withoutHash: files - summary.hashed_candidate_count };
}
