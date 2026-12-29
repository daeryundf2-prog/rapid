import type { EvidenceNumber } from "../../../../utils/exactNumber";
import { str, strOrNull } from "../common";
import { type Details, num } from "./values";

export interface RecordHighlight {
  offset?: number;
  length?: number;
  table?: string;
  rowid?: EvidenceNumber;
  message?: { index: number; subject?: string; messageId?: string };
}

/** Mail containers whose collector numbers messages from 0 (`source_index`, artifacts/email.py). */
const MAIL_FORMATS: Record<string, true> = { mbox: true, eml: true, emlx: true, maildir: true };

const OFFSET_KEYS = [
  "evtx_record_offset",
  "record_offset",
  "source_offset",
  "chunk_offset",
  "cell_offset",
  "entry_offset",
  "offset",
];

const LENGTH_KEYS = ["evtx_record_size", "record_size", "source_length", "candidate_length", "length"];

export function sqliteRowId(value: unknown): EvidenceNumber | undefined {
  if (typeof value === "number" && Number.isSafeInteger(value)) return value;
  if (typeof value === "bigint") return value;
  if (typeof value === "string" && /^-?\d+$/.test(value)) return BigInt(value);
  return undefined;
}

/** Byte/record locator the viewer can jump to; undefined when the row has none. */
export function recordHighlight(details: Details): RecordHighlight | undefined {
  const out: RecordHighlight = {};
  for (const key of OFFSET_KEYS) {
    if (key === "source_offset" && details.source_offset_unit === "line") continue;
    const n = num(details[key]);
    if (n !== null) {
      out.offset = n;
      break;
    }
  }
  for (const key of LENGTH_KEYS) {
    const n = num(details[key]);
    if (n !== null) {
      out.length = n;
      break;
    }
  }
  // SQLite row locators: `table`/`rowid`, or `source_table`/`source_rowid` (ai_agent_editor,
  // email_clients, generic.py, …): either way the selected record's own row (D30-2).
  const table = strOrNull(details.table) ?? strOrNull(details.source_table);
  const rowid = sqliteRowId(details.rowid) ?? sqliteRowId(details.source_rowid);
  if (table && rowid !== undefined) {
    out.table = table;
    out.rowid = rowid;
  }
  const index = num(details.source_index);
  if (index !== null && index >= 0 && MAIL_FORMATS[str(details.source_format)] === true) {
    out.message = { index: index + 1 };
    const subject = strOrNull(details.subject);
    const messageId = strOrNull(details.message_id);
    if (subject) out.message.subject = subject;
    if (messageId) out.message.messageId = messageId;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}
