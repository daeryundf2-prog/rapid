/* WHY: evidence views read these shapes from the FastAPI route builders in rapidtriage/api/app (routes_media.py, runops.py,
hex.py, sqlite.py, image.py, email.py, media.py, previews.py), core/sqlite_wal.py and the review routes (models.py
`CaseDbReviewBatchRequest`, routes_reports.py `BookmarkCreateRequest`); only fields the viewer reads are typed. */

import { pathArgument } from "../contracts/evidenceText";
import { api, apiResponse, type DownloadedFile, downloadFile, downloadFileWithDigest } from "./client";

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

export type PreviewType =
  | "text"
  | "json"
  | "xml"
  | "image"
  | "sqlite"
  | "email"
  | "media"
  | "hex"
  | "binary"
  /** A directory (runops.build_directory_preview): no content preview. */
  | "directory";

export interface HexRow {
  offset: number;
  offset_hex: string;
  hex: string;
  ascii: string;
}

export interface SqlitePreviewTable {
  name: string;
  row_count?: number | null;
  rows_status?: "read" | "time-budget-exceeded" | "error";
  column_count?: number;
  columns?: string[];
  primary_key_columns?: string[];
}

export interface SqliteSidecarInfo {
  exists?: boolean;
  size_bytes?: number;
  header?: {
    status?: string;
    page_size?: number | string;
    estimated_frame_count?: number;
  };
}

export interface SqliteSidecarStateProfile {
  requires_wal_review?: boolean;
  source_viewer_warning?: string;
  detected_sidecars?: string[];
  source_path?: string;
  sidecars?: { wal?: SqliteSidecarInfo; shm?: SqliteSidecarInfo; rollback_journal?: SqliteSidecarInfo };
}

export interface SqlitePreviewPayload {
  table_count?: number;
  tables?: SqlitePreviewTable[];
  sidecar_state_profile?: SqliteSidecarStateProfile;
  database_metadata?: {
    page_size?: number | string;
    sidecar_state_profile?: SqliteSidecarStateProfile;
    sqlite_snapshot?: { journal_note_ko?: string };
  };
  truncated?: boolean;
  error?: string;
}

export interface ImageSidecar {
  text?: string;
  source_path?: string;
  /** "analysis" = stored by a 처리-stage OCR 일괄 job (reused, never re-run here). */
  source?: string;
  analysis_id?: string;
}

/** media.classify_image: a rule-based hint (dimension-channel-rule), not a forensic classifier. */
export interface VisualClassification {
  label?: string;
  confidence?: number;
  method?: string;
}

export interface ImagePreviewPayload {
  decoded?: boolean;
  /** Why `decoded` is false; "decoder-unavailable" = the server has no Pillow (썸네일 꺼짐), not a damaged file. */
  decode_status?: string;
  width?: number | null;
  height?: number | null;
  hashes?: Record<string, string>;
  perceptual_hash?: string;
  /** pHash's first 8 hex digits: brightness only, a grouping hint — never a duplicate finding. */
  similarity_bucket?: string;
  visual_classification?: VisualClassification;
  /** `status: "queued-not-run"` = OCR never ran for this image (no text is not "empty"). */
  ocr_plan?: { status?: string };
  ocr_sidecar?: ImageSidecar;
  translation_sidecar?: ImageSidecar;
  refused_sidecar_links?: string[];
  korean_ocr_translation_profile?: { has_ocr_sidecar?: boolean; has_translation_sidecar?: boolean };
  error?: string;
}

export interface EmailAttachment {
  index: number;
  filename?: string;
  content_type?: string;
  size?: number;
  sha256?: string;
  exportable?: boolean;
  truncated?: boolean;
  incomplete_note_ko?: string;
  enclosed_attachments?: EnclosedAttachment[];
}

export interface EnclosedAttachment {
  within: number[];
  index: number;
  filename?: string;
  content_type?: string;
  size?: number | null;
  enclosed_in?: string;
}

/** A cloud-storage link found in a message body (email.body_share_links). */
export interface EmailShareLink {
  url: string;
  host: string;
}

export interface EmailMessage {
  index: number;
  subject?: string;
  from?: string;
  to?: string;
  cc?: string;
  bcc?: string;
  date?: string;
  date_iso?: string;
  message_id?: string;
  in_reply_to?: string;
  share_links?: EmailShareLink[];
  attachments?: EmailAttachment[];
  attachment_count?: number;
  body_preview?: string;
  body_truncated?: boolean;
  message_incomplete_note_ko?: string;
}

/** One thread of the mailbox (email.build_email_conversation_viewer). */
export interface EmailThread {
  thread_id?: string;
  subject?: string;
  message_count?: number;
  participants?: string[];
  first_date?: string;
  last_date?: string;
  attachment_count?: number;
  message_order?: {
    index?: number;
    date?: string;
    from?: string;
    to?: string;
    subject?: string;
    message_id?: string;
    reply_to?: string;
  }[];
}

export interface EmailPreviewPayload {
  message_count?: number;
  messages?: EmailMessage[];
  thread_count?: number;
  conversation_view?: { threads?: EmailThread[] };
  parse_diagnostics?: {
    source_truncated?: boolean;
    message_limit_reached?: boolean;
    message_size_truncated_count?: number;
  };
  error?: string;
}

export interface MediaCue {
  start?: string;
  end?: string;
  text?: string;
}

export interface TranscriptSegment {
  start: number;
  end: number;
  /** WHY: format: empty where the engine heard a voice and wrote no word. */
  text: string;
  /** WHY: format: from Whisper's own scores; null from an engine that gives none. */
  low_confidence: boolean | null;
}

export interface Transcript {
  machine_generated: true;
  note: string;
  source_damaged: boolean;
  source_sha256: string;
  engine: "tinyasr" | "whisper";
  engine_version: string;
  language: string;
  model: string;
  model_sha256: string;
  vad_sha256?: string | null;
  generated_at: string;
  segments: TranscriptSegment[];
}

export type TranscriptLanguage = "ko" | "auto";

export interface TranscriptStatus {
  tinyasr: "ready" | "model-missing" | "runtime-missing";
  ffmpeg: boolean;
  /** WHY: format: the one transcription the server does at a time; `here` when it is of this file, `seconds` how far it got. */
  running: { here: boolean; seconds: number } | null;
  transcript: Transcript | null;
}

export interface MediaSidecar {
  name?: string;
  path?: string;
  preview?: string;
  cues?: MediaCue[];
  cue_total?: number;
}

export interface MediaPreviewPayload {
  mime_type?: string;
  metadata?: {
    duration_seconds?: number | null;
    audio_channels?: number | null;
    sample_rate?: number | null;
    frame_count?: number | null;
  };
  source_hashes?: Record<string, string>;
  transcript_sidecars?: MediaSidecar[];
  refused_sidecar_links?: string[];
}

export interface JsonPreviewPayload {
  summary?: unknown;
  item_count?: number;
  truncated?: boolean;
  line_info?: {
    records?: Array<{ line: number; keys: string[] }>;
    invalid_count?: number;
    invalid_lines?: number[];
  };
}

export interface XmlNode {
  path?: string;
  tag?: string;
  text?: string;
  attributes?: Record<string, string>;
}

export interface XmlPreviewPayload {
  root_tag?: string;
  nodes?: XmlNode[];
  truncated?: boolean;
}

/** `GET /api/runs/{run}/source-preview?path=` (runops.build_source_preview). */
export interface SourcePreview {
  path: string;
  name: string;
  extension: string;
  size: number;
  /** epoch seconds (plain file) or ISO string (zip entry). */
  modified_at?: number | string;
  mime_type: string;
  download_url?: string;
  preview_type: PreviewType;
  /** Directory targets (`preview_type: "directory"`, size null). */
  is_directory?: boolean;
  text?: string;
  truncated?: boolean;
  message?: string;
  /** WHY: evidence: why the text of a document is missing, or not all of it. */
  content_note?: string;
  /** Some text in this preview is masked or withheld by the server (redact_document_text). */
  redacted?: boolean;
  /** Present only for `archive.zip::entry` previews. */
  container_path?: string;
  viewer_limitations?: string[];
  viewer_metadata?: { source_format?: string; strategy?: string; preview_status?: string; parser?: string };
  hex?: { rows?: HexRow[]; bytes_read?: number; truncated?: boolean };
  image?: ImagePreviewPayload;
  sqlite?: SqlitePreviewPayload;
  email?: EmailPreviewPayload;
  media?: MediaPreviewPayload;
  json?: JsonPreviewPayload;
  xml?: XmlPreviewPayload;
}

/** `GET /api/runs/{run}/source-metadata?path=&hash=` (runops.build_source_metadata). */
export interface SourceMetadata {
  path: string;
  name: string;
  extension: string;
  size: number;
  /** WHY: `null` for a copy taken out of the evidence whose time there is not known. */
  modified_at: string | null;
  created_at: string | null;
  mime_type: string;
  hashes: { md5?: string; sha1?: string; sha256?: string };
  hash_status: "not-requested" | "computed" | string;
  /** Directory targets (runops.build_directory_metadata): size null, no hashes. */
  is_directory?: boolean;
}

/** `GET /api/runs/{run}/source-hex-range` (hex.build_hex_range_citation_package). */
export interface HexRange {
  offset: number;
  offset_hex: string;
  size: number;
  rows: HexRow[];
  citation?: string;
}

/** `GET /api/runs/{run}/source-sqlite-table` (sqlite.build_sqlite_table_page). */
export interface SqliteTablePage {
  table: string;
  columns: string[];
  column_count: number;
  primary_key_columns?: string[];
  rows: Array<{ row_number: number; rowid: number | bigint | string; values: Record<string, unknown> }>;
  pagination: {
    offset: number;
    limit: number;
    returned: number;
    total: number | null;
    has_next: boolean;
    next_offset: number | null;
  };
}

/** `GET /api/runs/{run}/source-sqlite-wal-preview` (core/sqlite_wal.build_sqlite_wal_preview). */
export interface SqliteWalPreview {
  wal: {
    exists?: boolean;
    status?: string;
    header?: { page_size?: number; checkpoint_sequence?: number; checksum_valid?: boolean };
    estimated_frame_count?: number;
    preview_frame_count?: number;
    frames?: Array<{
      frame_index: number;
      page_number: number;
      is_commit_frame?: boolean;
      salt_matches_header?: boolean;
      /** WHY: SQLite file format 4.2: a frame counts only when its running checksum and all before it hold. */
      checksum_valid?: boolean;
      /** WHY: file format 4.4: only valid frames up to the last valid commit frame are applied; null when the
       *  preview stops before a later commit frame could come. */
      committed?: boolean | null;
    }>;
  };
  recovery_scope?: { deleted_record_candidate_count?: number; schema_mapped_record_count?: number };
}

/** `GET /api/runs/{run}/source-image-gallery` (image.build_image_gallery_page). */
export interface ImageGalleryPage {
  offset: number;
  limit: number;
  returned: number;
  total: number;
  has_next: boolean;
  next_offset: number | null;
  items: Array<{
    path: string;
    name: string;
    is_anchor?: boolean;
    /** WHY: evidence: the server's word on the content of a deleted file; empty when there is no doubt. */
    content?: string;
    size?: number;
    similarity_bucket?: string;
  }>;
}

/** `GET /api/runs/{run}/source-ocr-queue` (image.build_source_ocr_queue → core/ocr_queue). */
export interface OcrQueue {
  summary?: {
    candidate_count?: number;
    status_counts?: Record<string, number>;
    sidecar_imported_count?: number;
  };
  items?: Array<{ source_name?: string; source_path?: string; status?: string; language_hint?: string }>;
}

/** `GET /api/runs/{run}/source-ocr-translation` (image.build_source_ocr_translation_package). */
export interface OcrTranslation {
  summary?: {
    ocr_sidecar_present?: boolean;
    translation_required?: boolean;
  };
  side_by_side_review?: Array<{
    role: string;
    label: string;
    language_hint?: string;
    text?: string;
    truncated?: boolean;
  }>;
}

/** `GET /api/runs/{run}/source-email-attachment` (email.build_email_attachment_package). */
export interface EmailAttachmentPackage {
  filename?: string;
  content_type?: string;
  size?: number;
  hashes?: { sha256?: string; md5?: string; sha1?: string };
  copy_safe_citation?: { text?: string };
}

/** `GET /api/runs/{run}/source-media-cue` (media.build_media_cue_package). */
export interface MediaCuePackage {
  start?: string;
  end?: string;
  text?: string;
  copy_safe_citation?: { text?: string };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const ARCHIVE_SEPARATOR = "::";

/** `archive.zip::entry/x.json` → source-metadata (size, hash) describes the container. */
export function fileApiPath(path: string): string {
  const index = path.indexOf(ARCHIVE_SEPARATOR);
  return index > 0 ? path.slice(0, index) : path;
}

export function isArchiveEntryPath(path: string): boolean {
  return path.indexOf(ARCHIVE_SEPARATOR) > 0;
}

function runBase(runId: string): string {
  return `/api/runs/${encodeURIComponent(runId)}`;
}

function query(params: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined) continue;
    search.set(key, pathArgument(String(value)));
  }
  return search.toString();
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

export function fetchSourcePreview(
  runId: string,
  path: string,
  signal?: AbortSignal,
): Promise<SourcePreview> {
  return api<SourcePreview>(`${runBase(runId)}/source-preview?${query({ path })}`, { signal });
}

export function fetchSourceMetadata(
  runId: string,
  path: string,
  options: { hash?: boolean; signal?: AbortSignal } = {},
): Promise<SourceMetadata> {
  const params = query({ path: fileApiPath(path), hash: options.hash ? true : undefined });
  return api<SourceMetadata>(`${runBase(runId)}/source-metadata?${params}`, { signal: options.signal });
}

/** Server caps `length` at 64 KiB (HEX_RANGE_EXPORT_MAX_BYTES); 416 when offset ≥ size. */
export function fetchHexRange(
  runId: string,
  path: string,
  offset: number,
  length: number,
  signal?: AbortSignal,
): Promise<HexRange> {
  return api<HexRange>(`${runBase(runId)}/source-hex-range?${query({ path, offset, length })}`, { signal });
}

/** GET /source-text (runops.build_source_text): the start of a file as text, secrets masked. */
export interface SourceText {
  text: string;
  size: number;
  bytes_read: number;
  /** False when the file is longer than `bytes_read`. */
  complete: boolean;
  /** Some text is masked or withheld (BitLocker recovery key, saved password, private key, secret store). */
  redacted: boolean;
}

/** WHY: the server caps the text of an evidence file at 2 MiB (SOURCE_TEXT_MAX_BYTES) and redacts it like the preview; only 원본 받기 hands out raw bytes. */
export function fetchSourceText(
  runId: string,
  path: string,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<SourceText> {
  const params = query({ path, max_bytes: maxBytes });
  return api<SourceText>(`${runBase(runId)}/source-text?${params}`, { signal });
}

export interface SourceSearchMatch {
  offset: number;
  offset_hex?: string;
  byte_length?: number;
  line: number | string;
  snippet: string;
}

export interface SourceSearchPage {
  size: number;
  searchable: boolean;
  truncated: boolean;
  message: string;
  summary: {
    file_resume_token?: string;
    file_scan_end_offset?: number;
    file_text_encodings?: string[];
    file_text_encoding_guessed?: boolean;
    file_undecodable_byte_count?: number;
    file_first_undecodable_offset?: number | null;
  };
  matches: SourceSearchMatch[];
}

export function searchSourceFile(
  runId: string,
  path: string,
  keyword: string,
  options: { limit: number; resumeToken?: string; signal?: AbortSignal },
): Promise<SourceSearchPage> {
  const params = query({ path, keyword, limit: options.limit, file_resume_token: options.resumeToken });
  return api<SourceSearchPage>(`${runBase(runId)}/source-search?${params}`, { signal: options.signal });
}

/** One member of `GET /source-archive-entries` (core/archive_entry.list_archive_entries). */
export interface ArchiveEntryRow {
  name: string;
  /** `archive.zip::name`: opens the member in the viewer. */
  path: string;
  is_directory: boolean;
  /** folder · archive · image · video · audio · document · email · executable · database · other. */
  kind: string;
  size: number;
  compressed_size: number;
  modified_at: string;
  encrypted: boolean;
  nested_archive: boolean;
  openable: boolean;
  /** Why the member is not served (encrypted, zip bomb, too large, unsafe name, folder). */
  refusal_reason: string;
}

export interface ArchiveEntryPage {
  /** Members the list pages through: the filter's result, or the whole archive with no filter. */
  total: number;
  /** Members in the archive, filter or not. */
  archive_total?: number;
  /** How many of each kind the archive holds (always the whole archive). */
  kind_counts?: Record<string, number>;
  encrypted_count?: number;
  offset: number;
  returned: number;
  has_next: boolean;
  entries: ArchiveEntryRow[];
}

/** A page of a ZIP's members read from its central directory (server caps `limit` at 1000).
 *
 * `nameContains` and `kind` filter the whole directory on the server: a name in a 10,000-member
 * archive is found without paging through it.
 */
export function fetchArchiveEntries(
  runId: string,
  path: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
  nameContains = "",
  kind = "",
): Promise<ArchiveEntryPage> {
  return api<ArchiveEntryPage>(
    `${runBase(runId)}/source-archive-entries?${query({
      path,
      offset,
      limit,
      ...(nameContains ? { name_contains: nameContains } : {}),
      ...(kind ? { kind } : {}),
    })}`,
    { signal },
  );
}

export interface RecycledFolderFile {
  name: string;
  path: string;
  size: number | null;
  /** WHY: evidence: what is known of the bytes: "reused", "partly-reused", "unknown", "incomplete-copy". */
  content: string;
}

export interface RecycledFolderPage {
  files: RecycledFolderFile[];
  total: number;
  /** WHY: evidence: the folder is gone from the bin; these are only the files of it that were recovered. */
  recovered: boolean;
  /** WHY: evidence: links and folders that could not be listed; what is behind them is not in the list. */
  skipped: number;
}

export function fetchRecycledFolder(
  runId: string,
  index: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
): Promise<RecycledFolderPage> {
  return api<RecycledFolderPage>(
    `${runBase(runId)}/source-recycled-folder?${query({ path: index, offset, limit })}`,
    { signal },
  );
}

/** WHY: provenance: a file row or a search hit names a `$I` file only; this is the Recycle Bin record read from it. */
export async function fetchRecycleRecord(
  runId: string,
  path: string,
  signal?: AbortSignal,
): Promise<{ index: string; details: Record<string, unknown> } | null> {
  const kind = "windows-filesystem";
  const page = await api<{ artifacts?: Record<string, { artifacts?: Record<string, unknown>[] }> }>(
    `${runBase(runId)}/artifacts?${query({ kind, artifact_type: "recycle-bin-entry", path_contains: path, limit: 100 })}`,
    { signal },
  );
  // WHY: format: a search hit writes the path from the evidence root, the record writes it in full.
  const plain = (value: unknown) =>
    `/${String(value).replaceAll("\\", "/").replace(/^\/+/, "").normalize("NFC").toLowerCase()}`;
  const fits = (page.artifacts?.[kind]?.artifacts ?? []).filter((item) =>
    plain(item.path).endsWith(plain(path)),
  );
  // WHY: evidence: two volumes can hold a record of one name; which of them this file is, the short path does not say.
  const row = fits.find((item) => item.path === path) ?? (fits.length === 1 ? fits[0] : undefined);
  return row ? { index: String(row.path), details: (row.details ?? {}) as Record<string, unknown> } : null;
}

/** Server caps `limit` at 500 (SQLITE_TABLE_PAGE_MAX_ROWS). */
export function fetchSqliteTable(
  runId: string,
  path: string,
  table: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
): Promise<SqliteTablePage> {
  return api<SqliteTablePage>(
    `${runBase(runId)}/source-sqlite-table?${query({ path, table, offset, limit })}`,
    {
      signal,
    },
  );
}

export function fetchSqliteWalPreview(
  runId: string,
  path: string,
  maxFrames = 20,
): Promise<SqliteWalPreview> {
  return api<SqliteWalPreview>(
    `${runBase(runId)}/source-sqlite-wal-preview?${query({ path, max_frames: maxFrames })}`,
  );
}

export function fetchImageGallery(
  runId: string,
  path: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
): Promise<ImageGalleryPage> {
  return api<ImageGalleryPage>(`${runBase(runId)}/source-image-gallery?${query({ path, offset, limit })}`, {
    signal,
  });
}

export function fetchOcrQueue(runId: string, path: string, maxItems = 50): Promise<OcrQueue> {
  return api<OcrQueue>(`${runBase(runId)}/source-ocr-queue?${query({ path, max_items: maxItems })}`);
}

export function fetchOcrTranslation(
  runId: string,
  path: string,
  signal?: AbortSignal,
): Promise<OcrTranslation> {
  return api<OcrTranslation>(`${runBase(runId)}/source-ocr-translation?${query({ path })}`, { signal });
}

export function fetchEmailAttachment(
  runId: string,
  path: string,
  messageIndex: number,
  attachmentIndex: number,
): Promise<EmailAttachmentPackage> {
  return api<EmailAttachmentPackage>(
    `${runBase(runId)}/source-email-attachment?${query({
      path,
      message_index: messageIndex,
      attachment_index: attachmentIndex,
    })}`,
  );
}

export function saveEmailAttachment(
  runId: string,
  path: string,
  messageIndex: number,
  attachmentIndex: number,
  fallbackName: string,
  within: readonly number[] = [],
): Promise<DownloadedFile> {
  return downloadFileWithDigest(
    `${runBase(runId)}/source-email-attachment?${query({
      path,
      message_index: messageIndex,
      attachment_index: attachmentIndex,
      download: 1,
    })}${within.map((number) => `&within=${number}`).join("")}`,
    fallbackName,
  );
}

export function fetchMediaCue(
  runId: string,
  path: string,
  sidecarIndex: number,
  cueIndex: number,
): Promise<MediaCuePackage> {
  return api<MediaCuePackage>(
    `${runBase(runId)}/source-media-cue?${query({ path, sidecar_index: sidecarIndex, cue_index: cueIndex })}`,
  );
}

export function fetchTranscript(
  runId: string,
  path: string,
  signal?: AbortSignal,
): Promise<TranscriptStatus> {
  return api<TranscriptStatus>(`${runBase(runId)}/source-transcript?${query({ path })}`, { signal });
}

export function generateTranscript(
  runId: string,
  path: string,
  language: TranscriptLanguage,
): Promise<Transcript> {
  return api<Transcript>(`${runBase(runId)}/source-transcript?${query({ path, language })}`, {
    method: "POST",
  });
}

export function cancelTranscript(runId: string, path: string): Promise<{ stopping: boolean }> {
  return api<{ stopping: boolean }>(`${runBase(runId)}/source-transcript-cancel?${query({ path })}`, {
    method: "POST",
  });
}

export function downloadTranscriptModel(runId: string): Promise<{ tinyasr: "ready" }> {
  return api<{ tinyasr: "ready" }>(`${runBase(runId)}/source-transcript-model`, { method: "POST" });
}

export function downloadTranscriptReport(runId: string, path: string, fallbackName: string): Promise<string> {
  return downloadFile(`${runBase(runId)}/source-transcript-report?${query({ path })}`, fallbackName);
}

/** The original's bytes; an `archive.zip::entry` path streams that member, never the container. */
export function sourceFileUrl(runId: string, path: string): string {
  return `${runBase(runId)}/source-file?${query({ path })}`;
}

/**
 * The auth token travels only in a header (query tokens are rejected), so a
 * plain `<a href>`/`<img src>` cannot load the original. Fetch it as a blob.
 */
export async function fetchSourceBlob(runId: string, path: string, signal?: AbortSignal): Promise<Blob> {
  const response = await apiResponse(sourceFileUrl(runId, path), { signal });
  return response.blob();
}

/**
 * The first `maxBytes` of the original. The body is read as a stream and cancelled at the cap, so
 * a large file is never transferred whole; `complete` is false when bytes were left unread.
 */
export async function fetchSourcePrefix(
  runId: string,
  path: string,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<{ bytes: Uint8Array<ArrayBuffer>; complete: boolean }> {
  const response = await apiResponse(sourceFileUrl(runId, path), { signal });
  // A null body is an empty one (Fetch gives a body to every response that has content).
  const reader = response.body?.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let complete = true;
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    const room = maxBytes - total;
    if (value.length > room) {
      chunks.push(value.subarray(0, room));
      total += room;
      complete = false;
      await reader.cancel().catch(() => undefined);
      break;
    }
    chunks.push(value);
    total += value.length;
  }
  const bytes = new Uint8Array(total);
  let cursor = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, cursor);
    cursor += chunk.length;
  }
  return { bytes, complete };
}

/** Largest SVG shown in an `<img>`: it becomes a `data:` URL, a third larger than the file. */
export const SVG_INLINE_MAX_BYTES = 8 * 1024 * 1024;

/**
 * The original for an `<img>`, never as a URL that renders active content in the console's origin
 * (a `blob:` URL shares it, and "open image in new tab" makes it a document). An SVG — the one
 * image type that runs script as a document — comes back as a `data:` URL, whose origin is opaque.
 * Other image types stay blobs; any non-image type is relabelled application/octet-stream, which
 * `<img>` still sniffs and decodes and a new tab only downloads.
 */
export async function fetchSourceImage(
  runId: string,
  path: string,
  signal?: AbortSignal,
): Promise<Blob | string> {
  const blob = await fetchSourceBlob(runId, path, signal);
  const type = (blob.type.split(";")[0] ?? "").trim().toLowerCase();
  if (type !== "image/svg+xml") {
    return type.startsWith("image/") ? blob : blob.slice(0, blob.size, "application/octet-stream");
  }
  if (blob.size > SVG_INLINE_MAX_BYTES) {
    throw new Error("SVG가 8 MB를 넘어 화면에 표시하지 않습니다. 원본 받기로 내려받아 확인하세요.");
  }
  const svg = blob.slice(0, blob.size, "image/svg+xml");
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error ?? new Error("SVG를 읽지 못했습니다."));
    reader.readAsDataURL(svg);
  });
}

/** Server-side cached JPEG thumbnail (≤ 512 px; GET /source-thumbnail). */
export const THUMBNAIL_DEFAULT_SIZE = 160;

export function sourceThumbnailUrl(runId: string, path: string, size = THUMBNAIL_DEFAULT_SIZE): string {
  return `${runBase(runId)}/source-thumbnail?${query({ path, size })}`;
}

export async function fetchSourceThumbnailBlob(
  runId: string,
  path: string,
  size = THUMBNAIL_DEFAULT_SIZE,
  signal?: AbortSignal,
): Promise<Blob> {
  const response = await apiResponse(sourceThumbnailUrl(runId, path, size), { signal });
  return response.blob();
}

/** WHY: provenance: a picture inside another evidence file: its place there and the hash it had when it was recorded. */
export interface EmbeddedPictureRef {
  path: string;
  offset: number;
  length: number;
  sha256: string;
}

/** WHY: evidence: the server gives a JPEG of at most `size` px; the bytes themselves leave the evidence only by an export. */
export async function fetchEmbeddedPicture(
  runId: string,
  picture: EmbeddedPictureRef,
  size: number,
  signal?: AbortSignal,
): Promise<Blob> {
  const url = `${runBase(runId)}/source-embedded-picture?${query({ ...picture, size })}`;
  return (await apiResponse(url, { signal })).blob();
}
