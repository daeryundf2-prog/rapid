/**
 * Mode resolution: which viewer modes a target supports, why the others are
 * disabled (Korean reason → tab tooltip), and which one to auto-select.
 * Pure functions so the matrix is unit-testable without rendering.
 */

import type { EmailMessage, SourcePreview } from "../../api/viewer";
import type { ViewerMode, ViewerModeState, ViewerTarget } from "../../contracts/viewer";

export const MODE_ORDER: ViewerMode[] = [
  "source",
  "sqlite",
  "image",
  "document",
  "email",
  "media",
  "archive",
  "record",
  "hex",
  "meta",
];

export const MODE_LABELS: Record<ViewerMode, string> = {
  source: "원본",
  hex: "헥스",
  sqlite: "SQLite",
  image: "이미지",
  document: "문서",
  email: "이메일",
  media: "미디어",
  archive: "압축",
  record: "기록",
  meta: "메타",
};

/**
 * Extensions whose `text` preview is an extraction result (core/docs
 * SUPPORTED_DOC_EXTS minus the plain-text ones) — shown in the document tab.
 */
export const DOCUMENT_EXTENSIONS = new Set([
  ".pdf",
  ".docx",
  ".doc",
  ".xls",
  ".cell",
  ".ppt",
  ".show",
  ".odt",
  ".ods",
  ".odp",
  ".pptx",
  ".xlsx",
  ".rtf",
  ".msg",
  ".pst",
  ".ost",
  ".htm",
  ".html",
  ".hwp",
  ".hwpx",
]);

/**
 * Plain-text kinds (core/docs TEXT_EXTS). Past the server's size limit their preview comes back as
 * bytes; the source view then reads a capped prefix of the original instead of showing hex.
 */
export const TEXT_EXTENSIONS = new Set([
  ".cfg",
  ".conf",
  ".csv",
  ".ini",
  ".json",
  ".jsonl",
  ".log",
  ".md",
  ".tsv",
  ".txt",
  ".xml",
  ".yaml",
  ".yml",
]);

export const REASONS = {
  noRow: "선택된 행이 없습니다.",
  noPath: "원본 파일 경로가 없는 행입니다(파생 항목).",
  loading: "원본 정보를 불러오는 중입니다.",
  emptyFile: "빈 파일(0바이트)입니다.",
  notText: "텍스트로 읽을 수 없는 파일입니다.",
  documentHere: "추출 텍스트는 문서 탭에서 봅니다.",
  emailHere: "메일 헤더·본문은 이메일 탭에서 봅니다.",
  contentHere: "내용을 바로 볼 수 있는 파일입니다.",
  notSqlite: "SQLite 데이터베이스가 아닙니다.",
  notImage: "이미지 파일이 아닙니다.",
  notDocument: "PDF·DOCX 등 문서 텍스트 추출 대상이 아닙니다.",
  notEmail: "EML/MBOX 메일 파일이 아닙니다.",
  notMedia: "오디오·비디오 파일이 아닙니다.",
  notArchive: "ZIP 압축 파일이 아닙니다.",
  nestedArchive: "압축 파일 안의 압축 파일은 목록을 열지 않습니다.",
  directory: "디렉터리는 미리보기가 없습니다. 디렉터리 안의 파일을 선택하세요.",
} as const;

/** A directory target: flagged by its row, or answered as one by the preview API. */
export function isDirectoryTarget(target: ViewerTarget | null, preview: SourcePreview | null): boolean {
  return (
    target?.isDirectory === true || preview?.is_directory === true || preview?.preview_type === "directory"
  );
}

export interface ResolveInput {
  target: ViewerTarget | null;
  preview: SourcePreview | null;
  /** Preview request failed (message shown as the reason). */
  previewError?: string | null;
  loading?: boolean;
}

export interface ResolvedModes {
  modes: ViewerModeState[];
  best: ViewerMode | null;
}

function state(mode: ViewerMode, reason?: string): ViewerModeState {
  return reason ? { mode, available: false, reason } : { mode, available: true };
}

export function isDocumentPreview(preview: SourcePreview): boolean {
  return DOCUMENT_EXTENSIONS.has((preview.extension || "").toLowerCase());
}

/** A ZIP whose members can be listed: a run file, not a ZIP inside another (nesting stops at one level). */
export function isArchiveContainer(preview: SourcePreview): boolean {
  return (preview.extension || "").toLowerCase() === ".zip" && !preview.container_path;
}

/** A PDF whose bytes can be fetched: shown as pages (PdfView), whether or not text was extracted. */
export function isRenderablePdf(preview: SourcePreview): boolean {
  const pdf = (preview.extension || "").toLowerCase() === ".pdf" || preview.mime_type === "application/pdf";
  return pdf && preview.size > 0;
}

/** A plain-text kind the server answered as bytes (over its size limit): readable as a capped prefix. */
export function isTextPrefixPreview(preview: SourcePreview): boolean {
  return (
    preview.preview_type === "binary" &&
    TEXT_EXTENSIONS.has((preview.extension || "").toLowerCase()) &&
    preview.size > 0
  );
}

/**
 * The selected record's own message in a mail file's preview (D30-22): matched by its position
 * and cross-checked by subject / Message-ID, or the reason it cannot be shown. Never another
 * message of the same mailbox in its place.
 */
export function selectedEmailMessage(
  preview: SourcePreview,
  locator: NonNullable<NonNullable<ViewerTarget["highlight"]>["message"]>,
): { message: EmailMessage } | { reason: string } {
  const email = preview.email || {};
  const messages = email.messages || [];
  const message = messages.find((item) => item.index === locator.index);
  if (!message) {
    const diagnostics = email.parse_diagnostics || {};
    const partial = diagnostics.message_limit_reached || diagnostics.source_truncated;
    return {
      reason: partial
        ? `선택한 메시지(${locator.index}번째)는 미리보기가 해석한 범위(처음 ${messages.length}개) 밖입니다.`
        : `선택한 메시지(${locator.index}번째)를 미리보기에서 찾지 못했습니다.`,
    };
  }
  const differs = (recorded: string | undefined, shown: string | undefined) =>
    Boolean(recorded?.trim() && shown?.trim() && recorded.trim() !== shown.trim());
  if (differs(locator.subject, message.subject) || differs(locator.messageId, message.message_id)) {
    return {
      reason: `미리보기의 ${locator.index}번째 메시지가 선택한 레코드와 일치하지 않습니다(제목 또는 Message-ID).`,
    };
  }
  return { message };
}

/** WHY: a path the viewer opened itself (a ZIP member, the next photo) is not the artifact record it was opened from. */
export function openedPathLocator(path: string): string {
  return `source:${path}`;
}

export function isRecordTarget(target: ViewerTarget): boolean {
  if (target.ref.locator === openedPathLocator(target.sourcePath ?? "")) return false;
  return target.record === true || target.ref.collection === "artifacts";
}

export function hasRecordTab(target: ViewerTarget): boolean {
  if (target.ref.locator === openedPathLocator(target.sourcePath ?? "")) return false;
  return isRecordTarget(target) || target.ref.collection === "analysis";
}

/**
 * WHY: an examiner who opens a photo's artifact row wants the photo. The exception is a record inside a container of
 * other records: an SQLite database opens on its rows (other records, unredacted, D30-2/3) and a mailbox on its
 * messages, so those records come first unless the record's own message is found (D30-22).
 */
const CONTENT_MODES: Partial<Record<ViewerMode, true>> = {
  image: true,
  media: true,
  document: true,
  email: true,
};

/** Mode the payload naturally belongs to (before availability checks). */
export function naturalMode(preview: SourcePreview): ViewerMode {
  if (isArchiveContainer(preview)) return "archive";
  switch (preview.preview_type) {
    case "image":
      return "image";
    case "sqlite":
      return "sqlite";
    case "email":
      return "email";
    case "media":
      return "media";
    case "json":
    case "xml":
      return "source";
    case "text":
      return isDocumentPreview(preview) ? "document" : "source";
    default:
      // No structured preview: a PDF still renders from its bytes, an oversized text file still
      // reads as text; everything else falls back to hex.
      if (isRenderablePdf(preview)) return "document";
      return isTextPrefixPreview(preview) ? "source" : "hex";
  }
}

/** WHY: format: the Recycle Bin keeps the deletion record of photo.jpg in a file $I######.jpg, which holds no picture. */
export const RECYCLE_RECORD = /(?:^|[\\/]|::)(?:\d+-)?\$I[0-9A-Z]{6}(?:\.[^\\/]*)?$/i;

function hexState(preview: SourcePreview | null, target: ViewerTarget): ViewerModeState {
  if (!target.sourcePath) return state("hex", REASONS.noPath);
  if (preview && preview.size === 0) return state("hex", REASONS.emptyFile);
  return state("hex");
}

export function resolveModes(input: ResolveInput): ResolvedModes {
  const { target, preview, previewError, loading } = input;
  if (!target) {
    return { modes: MODE_ORDER.map((mode) => state(mode, REASONS.noRow)), best: null };
  }
  const recordTab = hasRecordTab(target);
  // WHY: an analysis hit at a byte offset is a part of its file (a carved URL in a photo); the whole photo must not pass for the evidence that was found.
  const partOfFile = target.ref.collection === "analysis" && target.highlight?.offset !== undefined;
  const recordFirst = isRecordTarget(target) || partOfFile;
  if (!target.sourcePath) {
    return {
      modes: MODE_ORDER.map((mode) =>
        mode === "record" || mode === "meta" ? state(mode) : state(mode, REASONS.noPath),
      ),
      best: "record",
    };
  }
  if (isDirectoryTarget(target, preview)) {
    return {
      modes: MODE_ORDER.map((mode) =>
        mode === "record" || mode === "meta" ? state(mode) : state(mode, REASONS.directory),
      ),
      best: "record",
    };
  }
  if (!preview) {
    const reason = previewError ? `미리보기를 불러오지 못했습니다: ${previewError}` : REASONS.loading;
    const modes = MODE_ORDER.map((mode) => {
      if (mode === "meta" || (mode === "record" && (recordTab || previewError))) return state(mode);
      if (mode === "hex" && (previewError || !loading)) return hexState(null, target);
      return state(mode, reason);
    });
    return { modes, best: recordFirst || previewError ? "record" : null };
  }

  const recycleRecord = RECYCLE_RECORD.test(target.sourcePath);
  const natural = recycleRecord ? "hex" : naturalMode(preview);
  const type = recycleRecord ? "binary" : preview.preview_type;
  const showsContent = natural !== "hex" && preview.size !== 0;
  const modes: ViewerModeState[] = MODE_ORDER.map((mode) => {
    switch (mode) {
      case "source":
        if (natural === "source") return state("source");
        if (natural === "document") return state("source", REASONS.documentHere);
        if (type === "email") return state("source", REASONS.emailHere);
        return state("source", REASONS.notText);
      case "hex":
        return hexState(preview, target);
      case "sqlite":
        return type === "sqlite" ? state("sqlite") : state("sqlite", REASONS.notSqlite);
      case "image":
        return type === "image" ? state("image") : state("image", REASONS.notImage);
      case "document":
        if (natural === "document") return state("document");
        if (DOCUMENT_EXTENSIONS.has((preview.extension || "").toLowerCase())) {
          // Extraction failed (preview_type stays "binary"); surface the API message.
          return state("document", preview.message || REASONS.notDocument);
        }
        return state("document", REASONS.notDocument);
      case "email":
        return type === "email" ? state("email") : state("email", REASONS.notEmail);
      case "media":
        return type === "media" ? state("media") : state("media", REASONS.notMedia);
      case "archive":
        if (natural === "archive") return state("archive");
        return (preview.extension || "").toLowerCase() === ".zip"
          ? state("archive", REASONS.nestedArchive)
          : state("archive", REASONS.notArchive);
      case "record":
        return recordTab || !showsContent ? state("record") : state("record", REASONS.contentHere);
      default:
        return state("meta");
    }
  });
  const available = (mode: ViewerMode) => modes.find((m) => m.mode === mode)?.available === true;
  // WHY: a single-message record opens on the mailbox evidence only when that message is found; a whole-mailbox record is the mailbox itself (PR #162 P2-2).
  const message = target.highlight?.message;
  const contentFirst =
    CONTENT_MODES[natural] === true &&
    available(natural) &&
    !partOfFile &&
    !(
      recordFirst &&
      natural === "email" &&
      message &&
      !("message" in selectedEmailMessage(preview, message))
    );
  let best: ViewerMode = (recordFirst && !contentFirst) || !showsContent ? "record" : natural;
  if (target.preferredMode && available(target.preferredMode)) {
    best = target.preferredMode;
  }
  return { modes, best };
}
