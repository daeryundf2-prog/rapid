import { api, apiResponse } from "./client";

/** WHY: format: how a document begins, from `rapidtriage/core/document_look`. Nothing in it is calculated, run or fetched. */
export interface DocumentLook {
  shape: "sheet" | "page" | "slide" | "pdf" | "none";
  /** WHY: evidence: the format that the content has; `mismatch` says that the name claims another one. */
  kind: string;
  kind_name: string;
  named: string;
  mismatch: boolean;
  reason: string;
  /** WHY: evidence: what the document hides. */
  note?: string;
  size?: number;
  sheet?: string;
  columns?: string[];
  rows?: { number: number; cells: string[] }[];
  title?: string;
  lines?: string[];
  /** WHY: provenance: the program stored a picture of the first page, which can be older than the text. */
  picture?: boolean;
}

const base = (runId: string) => `/api/runs/${encodeURIComponent(runId)}`;

export function fetchDocumentLook(
  runId: string,
  path: string,
  extent: { rows: number; columns: number },
  signal?: AbortSignal,
): Promise<DocumentLook> {
  const query = new URLSearchParams({ path, rows: String(extent.rows), columns: String(extent.columns) });
  return api<DocumentLook>(`${base(runId)}/source-document-look?${query}`, { signal });
}

/** WHY: format: a stretch of text and how the file says it is drawn: `b`, `i`, `u`, and `g` where a picture stands. */
export type PageRun = [text: string, marks: string];

export type PageBlock =
  | { runs: PageRun[]; align: "" | "center" | "right"; heading: number }
  | { rows: { blocks: PageBlock[]; colspan: number; rowspan: number }[][] };

export interface PaneSlide {
  title: string;
  lines: string[];
  /** WHY: evidence: the author left this slide out of the show. */
  hidden: boolean;
  picture: boolean;
  cut: boolean;
}

/** WHY: format: how a document looks beside its text, from `document_pane` in `rapidtriage/core/document_look`. */
export interface DocumentPaneLook extends Omit<DocumentLook, "shape"> {
  shape: "sheet" | "page" | "slides" | "none";
  /** WHY: evidence: the document goes on behind what is drawn. */
  more?: boolean;
  blocks?: PageBlock[];
  slides?: PaneSlide[];
  count?: number;
  sheets?: { name: string; hidden: boolean }[];
  at?: number;
}

export function fetchDocumentPane(
  runId: string,
  path: string,
  asked: { sheet: number | null; rows: number; columns: number },
  signal?: AbortSignal,
): Promise<DocumentPaneLook> {
  const query = new URLSearchParams({ path, rows: String(asked.rows), columns: String(asked.columns) });
  if (asked.sheet !== null) query.set("sheet", String(asked.sheet));
  return api<DocumentPaneLook>(`${base(runId)}/source-document-pane?${query}`, { signal });
}

export async function fetchDocumentPicture(
  runId: string,
  path: string,
  size: number,
  signal?: AbortSignal,
): Promise<Blob> {
  const query = new URLSearchParams({ path, size: String(size) });
  return (await apiResponse(`${base(runId)}/source-document-picture?${query}`, { signal })).blob();
}
