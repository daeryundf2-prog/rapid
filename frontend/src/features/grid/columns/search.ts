import type { RawRow } from "../../../api/collections";
import type { GridRow } from "../../../contracts/collection";
import { shownName } from "../../../state/evidenceView";
import { artifactTypeLabel } from "../../filters/typeLabels";
import { domainLabel } from "../../search/domainLabel";
import { fetchSearchPage } from "../../search/rows";
import type { CollectionDef } from "../types";
import { summarizeArtifact } from "./artifactSummary";
import { artifactsCollection } from "./artifacts";
import {
  baseName,
  col,
  fieldStr,
  isRecord,
  joinList,
  makeRef,
  makeRow,
  sha256Of,
  str,
  strOrNull,
} from "./common";
import { fileCategoryLabel, withCopyTime } from "./files";
import { isMailMessage, mailItemLabel, mailItemTitle, mailTimeZone, UNTITLED_MAIL } from "./mail";
import { matchContextCell } from "./SearchCells";
import {
  contextText,
  MATCH_FIELD_LABELS,
  type MatchContext,
  searchHitTexts,
  searchMatch,
  snippetContext,
} from "./searchMatch";
import { targetCell } from "./TargetCell";
import { eventTypeLabel, TIMELINE_SOURCE_LABELS } from "./timeline";
import { type TimelineTarget, timelineTarget } from "./timelineTarget";

/**
 * Korean names of the search sources (core/search.py): the timeline's 파일 / 문서 / 아티팩트 plus
 * the sources only search has. The raw id stays the tooltip and the filter value.
 */
export const SEARCH_SOURCE_LABELS: Readonly<Record<string, string>> = {
  ...TIMELINE_SOURCE_LABELS,
  documents: "문서",
  web: "웹 기록",
  timeline: "타임라인",
  indicators: "지표",
  ocr: "OCR",
};

/**
 * 유형 of a hit in Korean (F11): a timeline hit by its event (the timeline's 이벤트 text), an
 * artifact by its type (falling back to its family), a document by its format, a file by its
 * category. An unnamed id is shown whole (the tooltip has it too).
 */
export function searchTypeLabel(raw: Record<string, unknown>): string {
  const source = str(raw.source);
  const kind = str(raw.kind);
  const metadata = isRecord(raw.metadata) ? raw.metadata : {};
  if (source === "timeline") {
    const details = isRecord(metadata.details) ? metadata.details : {};
    return eventTypeLabel(kind, strOrNull(details.artifact_type));
  }
  if (source === "artifacts" || source === "web") {
    return artifactTypeLabel(str(raw.title)) ?? artifactTypeLabel(kind) ?? (str(raw.title) || kind);
  }
  if (source === "documents")
    return (
      (metadata.matched_attachment ? "메일 첨부" : mailItemLabel(metadata.item_kind)) ??
      (kind ? `${kind.toUpperCase()} 문서` : "문서")
    );
  if (source === "files") return fileCategoryLabel(kind);
  if (source === "ocr") return "OCR 텍스트";
  return kind;
}

/** 항목 of a hit: a timeline event's target (F10, whole), an artifact's file, else the server title. */
function searchTitle(
  raw: Record<string, unknown>,
  index: number,
): Pick<TimelineTarget, "text" | "display" | "kind"> {
  const source = str(raw.source);
  const metadata = isRecord(raw.metadata) ? raw.metadata : {};
  const path = strOrNull(raw.path);
  if (source === "timeline") {
    const target = timelineTarget({ ...metadata, summary: metadata.summary ?? raw.title });
    if (target.text) return target;
  }
  const plain = (text: string) => ({ text, display: text, kind: "text" as const });
  if (source === "documents" && metadata.item_kind) {
    const mail = mailItemTitle(metadata) ?? baseName(path);
    return plain(strOrNull(metadata.matched_attachment) ?? mail);
  }
  if (isMailRow(metadata.artifact_type)) {
    const details = isRecord(metadata.details) ? metadata.details : {};
    return plain(summarizeArtifact(str(metadata.artifact_type), details, path).title);
  }
  if ((source === "artifacts" || source === "web") && path) return plain(baseName(path));
  return plain(shownName(str(raw.title), path) || baseName(path) || `결과 ${index + 1}`);
}

function isMailRow(type: unknown): boolean {
  return type === "email-attachment" || isMailMessage(str(type));
}

function parentMail(raw: Record<string, unknown>): string {
  const metadata = isRecord(raw.metadata) ? raw.metadata : {};
  const details = isRecord(metadata.details) ? metadata.details : isRecord(raw.fields) ? raw.fields : {};
  if ((metadata.artifact_type ?? raw.artifact_type) === "email-attachment")
    return str(details.message_subject) || UNTITLED_MAIL;
  if (raw.matched_attachment) return str(raw.title) || UNTITLED_MAIL;
  return metadata.matched_attachment ? (mailItemTitle(metadata) ?? "") : "";
}

/** Search columns, highest priority first (narrow panes keep the hit's name and its context). */
export const SEARCH_PRIORITY = [
  "title",
  "preview",
  "matchField",
  "source",
  "kind",
  "review",
  "timestamp",
  "keywords",
  "path",
] as const;

/** Collections an index hit can belong to. */
const HIT_COLLECTIONS = ["files", "docs", "artifacts", "indicators", "analysis"] as const;

/** What the viewer names as still loading for an artifact hit (the index keeps a few fields). */
const INDEX_OMITTED = "색인에 없는 필드";

function indexTypeLabel(raw: RawRow): string {
  if (raw.matched_attachment) return "메일 첨부";
  const fields = isRecord(raw.fields) ? raw.fields : {};
  const type = str(raw.artifact_type);
  const documentKind = raw.collection === "docs" && /^document-(\w+)$/.exec(type)?.[1];
  return (
    mailItemLabel(fields.item_kind) ??
    artifactTypeLabel(type) ??
    (documentKind ? `${documentKind.toUpperCase()} 문서` : raw.collection === "files" ? "파일" : "")
  );
}

/**
 * An index hit (`POST /search/query`). The row keeps the address of the record it found
 * (`{collection, kind, locator}`), so review marks and the viewer treat it as that record; an
 * artifact hit also takes the artifact row shape and lets the viewer load the full record.
 * `ref.source` marks it as a hit: its locator is no position in the search results.
 */
function indexRow(raw: RawRow): GridRow {
  const collection = HIT_COLLECTIONS.find((id) => id === raw.collection) ?? "search";
  const kind = strOrNull(raw.kind) ?? undefined;
  const locator = str(raw.locator);
  const path = strOrNull(raw.source_path) ?? strOrNull(raw.path);
  const hashes = isRecord(raw.hashes) ? raw.hashes : {};
  const matched = Array.isArray(raw.matched) ? raw.matched.map((m) => (isRecord(m) ? str(m.term) : "")) : [];
  // WHY: the index keeps a timestamp that names no UTC instant (unknown zone, a day only) as the evidence writes it.
  const wall = strOrNull(raw.ts_wall);
  const hit = {
    pointer: locator,
    source: collection,
    keywords: matched.filter(Boolean).join(", "),
    preview: isRecord(raw.snippet) ? str(raw.snippet.text) : "",
    matchContext: snippetContext(raw.snippet),
    parentMail: parentMail(raw),
    namedMail: Boolean(isRecord(raw.fields) && raw.fields.item_kind) || isMailRow(raw.artifact_type),
    typeLabel: indexTypeLabel(raw),
    ...(wall ? { tsZone: strOrNull(raw.ts_timezone) ?? "local-unknown" } : {}),
  };
  const title =
    strOrNull(raw.matched_attachment) ?? (shownName(str(raw.title), path) || baseName(path) || locator);
  const timestamp = strOrNull(raw.ts) ?? wall;
  const provider = domainLabel(str(raw.domain) || collection);
  const recordIndex = /^\/artifacts\/(\d+)$/.exec(locator)?.[1];
  if (collection === "artifacts" && kind && recordIndex !== undefined) {
    const record = {
      artifact_type: raw.artifact_type,
      path,
      details: raw.fields,
      details_omitted: [INDEX_OMITTED],
      _kind: kind,
      _index: Number(recordIndex),
    };
    const row = artifactsCollection.mapRow(record, Number(recordIndex), { ref: { id: "artifacts", kind } });
    return {
      ...row,
      rowKey: raw.artifact_type === "archive-entry" ? `${row.rowKey}:entry:${raw.doc_id}` : row.rowKey,
      ref: { ...row.ref, source: collection },
      title,
      timestamp: timestamp ?? row.timestamp,
      provider,
      fields: { ...row.fields, ...hit },
    };
  }
  return makeRow(
    { ...makeRef(collection, locator, kind), source: collection },
    {
      title,
      sourcePath: path,
      timestamp,
      artifactType: strOrNull(raw.artifact_type),
      provider,
      sha256: sha256Of(hashes.sha256),
    },
    hit,
  );
}

/**
 * A scan match (`GET /search`): addressed by its pointer inside the search collection.
 *
 * The 일치 위치 · 일치 문맥 · 판정 columns read `matchField` / `matchContext` / `typeLabel`.
 * A row that leaves them out shows those columns blank — the hit is listed but **where it
 * matched is lost**, which is the one thing the search grid is for.
 */
function scanRow(raw: RawRow, index: number): GridRow {
  const source = str(raw.source);
  const kind = strOrNull(raw.kind);
  const pointer = str(raw.pointer);
  const path = strOrNull(raw.path);
  const metadata = isRecord(raw.metadata) ? raw.metadata : {};
  const hashes = isRecord(metadata.source_hashes) ? metadata.source_hashes : {};
  // ref.locator is the API pointer (mark-able by S2/the bookmark API); a scheme prefix such as
  // "docs-index:/results/3" is dropped. rowKey stays unique by adding source and kind.
  const locator = pointer.includes(":/")
    ? pointer.slice(pointer.indexOf(":/") + 1)
    : pointer || `/search/${index}`;
  const ref = { ...makeRef("search", locator, kind ?? undefined), source };
  const match = searchMatch(raw);
  // A hit with no readable context (a fuzzy match) reads its own text, never the JSON preview.
  const fallback = searchHitTexts(raw).body[0] ?? "";
  const title = searchTitle(raw, index);
  const timestamp = strOrNull(raw.timestamp) ?? strOrNull(metadata.timestamp);
  const mailZone = isMailRow(metadata.artifact_type) ? mailTimeZone(timestamp) : null;
  const row = makeRow(
    ref,
    {
      title: title.text,
      sourcePath: path,
      timestamp,
      artifactType: kind,
      provider: strOrNull(source),
      sha256: sha256Of(metadata.sha256, hashes.sha256),
    },
    {
      pointer,
      source,
      keywords: joinList(raw.matched_keywords),
      namedMail: Boolean(metadata.item_kind) || isMailRow(metadata.artifact_type),
      typeLabel: searchTypeLabel(raw),
      parentMail: parentMail(raw),
      matchField: match.fields.map((field) => MATCH_FIELD_LABELS[field]).join(", "),
      matchContext: match.context,
      preview: contextText(match.context) || fallback.slice(0, 120),
      serverTitle: str(raw.title),
      targetDisplay: title.display,
      targetKind: title.kind,
      ...(mailZone ? { tsZone: mailZone } : {}),
    },
  );
  row.rowKey = `search:${[source, kind, locator].filter(Boolean).join(":")}`;
  return row;
}

export const searchCollection: CollectionDef = {
  id: "search",
  label: "검색 결과",
  // True for a search without hits and for one the analyst cancelled (the status line says which).
  emptyText: "표시할 검색 결과가 없습니다.",
  source: "paged",
  fetch: fetchSearchPage,
  mapRow: (raw, index) => (typeof raw.doc_id === "number" ? indexRow(raw) : scanRow(raw, index)),
  columns: [
    { ...col.title("항목", 260), render: targetCell, tooltip: (r) => fieldStr(r, "serverTitle") || r.title },
    col.review(),
    col.field("source", "출처", 120, ["analysis", "compact", "source"], (r) => r.provider, {
      format: (r) =>
        fieldStr(r, "parentMail") || (SEARCH_SOURCE_LABELS[r.provider ?? ""] ?? r.provider ?? ""),
      tooltip: (r) =>
        fieldStr(r, "parentMail") ? `첨부된 메일: ${fieldStr(r, "parentMail")}` : (r.provider ?? ""),
    }),
    col.field("kind", "유형", 160, ["analysis", "compact"], (r) => r.artifactType, {
      format: (r) => fieldStr(r, "typeLabel") || (r.artifactType ?? ""),
      tooltip: (r) => r.artifactType ?? "",
    }),
    col.field("keywords", "일치", 140, ["analysis"], (r) => fieldStr(r, "keywords")),
    col.field("matchField", "일치 위치", 120, ["analysis"], (r) => fieldStr(r, "matchField")),
    col.field("preview", "일치 문맥", 420, ["analysis"], (r) => fieldStr(r, "preview"), {
      minWidth: 200,
      render: matchContextCell,
      tooltip: (r) => {
        const context = r.fields.matchContext as MatchContext | null | undefined;
        return context?.field
          ? `${MATCH_FIELD_LABELS[context.field]}: ${contextText(context)}`
          : fieldStr(r, "preview");
      },
    }),
    withCopyTime(col.timestamp(170, ["analysis"])),
    col.path(420, ["analysis", "source"]),
    col.sha256(),
  ],
  widthPriority: () => SEARCH_PRIORITY,
};
