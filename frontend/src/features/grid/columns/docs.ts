import { DOCS_MATCHED, DOCS_UNMATCHED, fetchDocsPage } from "../../../api/collections";
import type { GridRow } from "../../../contracts/collection";
import { isRecovered } from "../../../state/evidenceView";
import { type EvidenceNumber, isEvidenceNumber } from "../../../utils/exactNumber";
import type { CollectionDef } from "../types";
import {
  baseName,
  col,
  exactBytes,
  fieldStr,
  formatBytes,
  isRecord,
  joinList,
  makeRef,
  makeRow,
  str,
  strOrNull,
} from "./common";
import { fileNameCell } from "./FileCells";
import { modifiedTimeOf, modifiedTooltip } from "./files";
import { mailItemLabel, mailItemTitle } from "./mail";

/** `text_status` of a document (core/doc_text.py) → Korean. */
export const TEXT_STATUS_LABELS: Readonly<Record<string, string>> = {
  ok: "본문 있음",
  "no-text": "본문 없음",
  encrypted: "암호화",
  "image-only": "이미지만",
  "numbers-only": "숫자만",
  "binary-rejected": "본문 아님(이진)",
  unsupported: "지원 안 함",
  "too-large": "크기 초과",
  error: "추출 오류",
};

export function omittedAttachments(row: GridRow): string {
  const omitted = row.fields.attachments_not_indexed;
  if (!Array.isArray(omitted) || !omitted.length) return "";
  const reasons = omitted
    .filter(isRecord)
    .map((a) => [str(a.name), textStatusLabel(str(a.status)), str(a.reason)].filter(Boolean).join(" · "));
  return [`미색인 첨부 ${omitted.length}개`, ...reasons].join(" · ");
}

function matchText(row: GridRow): string {
  return row.fields.matched === true ? "일치" : "—";
}

function matchTooltip(row: GridRow): string {
  const message =
    row.fields.matched === true ? `키워드 일치: ${fieldStr(row, "keywords")}` : unmatchedText(row);
  const omitted = omittedAttachments(row);
  if (!omitted) return message;
  return [message === "키워드 일치 없음" ? "읽은 범위에서 키워드 일치 없음" : message, omitted].join(" · ");
}

/** WHY: a document without a keyword match is evidence of absence only when read: its text was searched, or it was never read. */
function unmatchedText(row: GridRow): string {
  const status = fieldStr(row, "textStatus");
  if (status === "ok" || (!status && row.fields.encrypted !== true)) return "키워드 일치 없음";
  if (status === "no-text" && !unreadContent(fieldStr(row, "textReason")))
    return "키워드 일치 없음 (본문 없음)";
  return `본문을 읽지 못해 키워드를 찾지 못한 문서 (${textStatusLabel(status || "encrypted", fieldStr(row, "textReason"))})`;
}

/**
 * Korean text state of a docs row. A `no-text` document whose reason says its content was not
 * read as text reads "이미지만" (a scan: "이미지 전용 페이지 …: OCR 필요") or "숫자만" (an .xls
 * with "문자열 셀 없음(숫자만 …)").
 */
export function textStatusLabel(status: string, reason = ""): string {
  if (!status) return "";
  const unread = status === "no-text" ? unreadContent(reason) : null;
  if (unread) return TEXT_STATUS_LABELS[unread] as string;
  return TEXT_STATUS_LABELS[status] ?? status;
}

/** The kind of content a `no-text` reason says was there but not read as text; null = genuinely empty. */
function unreadContent(reason: string): "image-only" | "numbers-only" | null {
  if (/이미지|image|OCR/i.test(reason)) return "image-only";
  if (/숫자/.test(reason)) return "numbers-only";
  return null;
}

/**
 * `text_length` when the text was actually read: ok, a genuinely empty no-text, or an older row
 * with a count. A scan or a numbers-only workbook (no-text with such a reason) is unknown, not 0.
 */
function textLengthOf(raw: Record<string, unknown>): number | null {
  if (typeof raw.text_length !== "number") return null;
  const status = str(raw.text_status);
  if (status === "ok") return raw.text_length;
  if (status === "no-text") return unreadContent(str(raw.text_reason)) ? null : raw.text_length;
  return !status && raw.text_length > 0 ? raw.text_length : null;
}

export const docsCollection: CollectionDef = {
  id: "docs",
  label: "문서",
  source: "paged",
  fetch: (runId, query, signal) =>
    fetchDocsPage(
      runId,
      query.offset,
      query.limit,
      signal,
      query.ref.category === DOCS_MATCHED
        ? "matched"
        : query.ref.category === DOCS_UNMATCHED
          ? "unmatched"
          : "all",
      query.text,
      query.artifactTypes,
    ),
  mapRow: (raw, position, ctx) => {
    const path = strOrNull(raw.path);
    const modified = modifiedTimeOf(raw);
    // `candidates` rows (every document) vs the older `results` list (matches only).
    const list = ctx?.page?.meta?.docs_rows === "candidates" ? "candidates" : "results";
    const own = typeof raw.record_index === "number" ? raw.record_index : raw.candidate_index;
    const index = typeof own === "number" && Number.isInteger(own) && own >= 0 ? own : position;
    const status = str(raw.text_status);
    const omitted = Array.isArray(raw.attachments_not_indexed) ? raw.attachments_not_indexed : [];
    const unread =
      status === "no-text" ? !!unreadContent(str(raw.text_reason)) : status !== "" && status !== "ok";
    const keywords = Array.isArray(raw.matched_keywords) ? raw.matched_keywords : [];
    const matched =
      typeof raw.matched === "boolean" ? raw.matched : list === "results" || keywords.length > 0;
    return makeRow(
      makeRef("docs", `/${list}/${index}`),
      {
        title: mailItemTitle(raw) ?? (baseName(path) || `문서 ${index + 1}`),
        sourcePath: path,
        timestamp: modified.origin === "acquisition-copy" ? null : modified.value,
        artifactType: strOrNull(raw.kind),
      },
      {
        modifiedAt: modified.value,
        modifiedOrigin: modified.origin,
        ...(modified.origin === "zip-entry-local-time" ? { tsZone: "local-unknown" } : {}),
        kind: str(raw.kind),
        ...(isRecovered(path) ? { deletion: "deleted" } : {}),
        itemKind: str(raw.item_kind),
        namedMail: mailItemTitle(raw) !== null,
        kindLabel: mailItemLabel(raw.item_kind) ?? str(raw.kind),
        keywords: joinList(raw.matched_keywords),
        keywordCount: keywords.length,
        preview: str(raw.preview),
        // WHY: the documents output writes size 0 for an item of a mailbox, which has no byte size of its own.
        size:
          isEvidenceNumber(raw.size) && !(raw.size === 0 && mailItemTitle(raw) !== null) ? raw.size : null,
        matched,
        textStatus: status,
        ...(omitted.length ? { attachments_not_indexed: omitted } : {}),
        ...(unread || raw.encrypted === true || omitted.length ? { coverage: "partial" } : {}),
        textReason: str(raw.text_reason),
        encrypted: raw.encrypted === true,
        // 글자 수 (core/doc_text.DocumentText.as_metadata): what separates a document with
        // something in it from a 2 MB file whose pages are empty. Only a document whose text was
        // read (ok / no-text) has a count: core/docs.py also writes 0 for too-large, encrypted,
        // unsupported, binary-rejected and error documents, whose length is unknown, not 0.
        textLength: textLengthOf(raw),
      },
    );
  },
  columns: [
    { ...col.title("이름", 260), render: fileNameCell },
    col.review(),
    col.field("kind", "형식", 80, ["analysis", "compact"], (r) => fieldStr(r, "kindLabel"), {
      tooltip: (r) => {
        const time = modifiedTooltip(r);
        return [fieldStr(r, "kind"), time ? `수정 시각 · ${time}` : ""].filter(Boolean).join(" · ");
      },
    }),
    col.field("matched", "일치", 70, ["analysis", "compact"], (r) => r.fields.matched === true, {
      format: matchText,
      exportFormat: (r) => [matchText(r), omittedAttachments(r)].filter(Boolean).join(" · "),
      tooltip: matchTooltip,
    }),
    col.field("textStatus", "본문", 100, ["analysis", "source"], (r) => fieldStr(r, "textStatus") || null, {
      format: (r) =>
        r.fields.encrypted === true && !fieldStr(r, "textStatus")
          ? (TEXT_STATUS_LABELS.encrypted as string)
          : textStatusLabel(fieldStr(r, "textStatus"), fieldStr(r, "textReason")),
      tooltip: (r) =>
        [textStatusLabel(fieldStr(r, "textStatus"), fieldStr(r, "textReason")), fieldStr(r, "textReason")]
          .filter(Boolean)
          .join(": "),
    }),
    // Next to 본문 so the state and the amount read together: 본문 있음 · 12 글자 is a stub.
    col.field(
      "textLength",
      "글자 수",
      90,
      ["analysis", "compact"],
      (r) => (r.fields.textLength as number | null) ?? null,
      {
        align: "right",
        // An unread document (모름) is not a hollow one: a 글자 수 filter keeps it in view.
        filterKeepsUnknown: true,
        format: (r) => {
          const length = r.fields.textLength;
          return typeof length === "number" ? length.toLocaleString("ko-KR") : "모름";
        },
        tooltip: (r) => {
          const length = r.fields.textLength;
          if (typeof length === "number")
            return `추출한 본문 ${length.toLocaleString("ko-KR")}자: 정렬·숫자 필터(cf=textLength>500)로 알맹이 없는 문서를 내린다(본문을 추출하지 못한 문서는 '모름'으로 남는다)`;
          const status = fieldStr(r, "textStatus");
          if (!status) return "본문 글자 수를 기록하지 않은 행입니다";
          const why = [textStatusLabel(status, fieldStr(r, "textReason")), fieldStr(r, "textReason")]
            .filter(Boolean)
            .join(": ");
          return `본문을 추출하지 못해 글자 수를 모릅니다. ${why}`;
        },
      },
    ),
    col.field("keywords", "일치 키워드", 180, ["analysis"], (r) => fieldStr(r, "keywords")),
    col.field("preview", "미리보기", 360, ["analysis"], (r) => fieldStr(r, "preview")),
    col.field(
      "size",
      "크기",
      90,
      ["analysis", "compact"],
      (r) => (r.fields.size as EvidenceNumber | null) ?? null,
      {
        align: "right",
        format: (r) => formatBytes(r.fields.size),
        exportFormat: (r) => exactBytes(r.fields.size),
      },
    ),
    col.path(420),
  ],
};
