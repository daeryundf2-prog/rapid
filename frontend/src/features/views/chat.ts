/**
 * Chat model (S9, plan X6). Pure: messenger artifact rows → conversations of
 * bubbles, plus keyword highlighting. Field names follow the parsers
 * (artifacts/mobile/messengers.py, kakaotalk_*.py): `details.message_text`
 * (or `_preview`), `conversation_id` / `conversation_title`, `timestamp`,
 * `participants`, `attachment_name`, `sender` / `recipient`, with the
 * vendor row under `details.raw` (sender/from/author, message/text/body).
 */

import type { GridRow } from "../../contracts/collection";
import { shownPath } from "../../state/evidenceView";
import { parseInstant } from "../../utils/time";

export interface ChatMessage {
  row: GridRow;
  conversationId: string;
  conversationLabel: string;
  store: string;
  service: string;
  sender: string;
  recipient: string;
  /** WHY: evidence conversation: The other party when the record names only that (Android SMS `address`). */
  counterpart: string;
  timestamp: string | null;
  text: string;
  attachments: string[];
  /** Sent by the device owner (drawn on the right). */
  outgoing: boolean;
}

export interface Conversation {
  id: string;
  label: string;
  service: string;
  participants: string[];
  messages: ChatMessage[];
  lastTimestamp: string | null;
}

type Rec = Record<string, unknown>;

const isRec = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);

function text(v: unknown): string {
  if (typeof v === "string") return v.trim();
  if (typeof v === "number") return String(v);
  return "";
}

function firstText(sources: Rec[], keys: string[]): string {
  for (const source of sources) {
    for (const key of keys) {
      const value = text(source[key]);
      if (value) return value;
    }
  }
  return "";
}

function baseName(path: string | null): string {
  if (!path) return "";
  return (
    path
      .replace(/[\\/]+$/, "")
      .split(/[\\/]/)
      .pop() ?? path
  );
}

/** Hint after a bare numeric id where a name is expected (KakaoTalk chat / user ids, m11). */
export const UNRESOLVED_NAME_HINT = "(이름 미해석)";

/** True for a bare numeric id (5+ digits): the parser could not resolve a name for it. */
export function isUnresolvedId(value: string): boolean {
  return /^-?\d{5,}$/.test(value.trim());
}

/**
 * WHY: evidence conversation: One person under the ways a number is written ("+82 10-…", "010-…"): the server's `phone_key`
 * (core/triage_rules/mobile.py). Anything that is not only a number stays as written.
 */
function personKey(value: string): string {
  if (!/^[+\d\s().-]+$/.test(value)) return value;
  let digits = value.replace(/\D/g, "");
  if (digits.startsWith("82") && digits.length > 9) digits = `0${digits.slice(2)}`;
  return digits.length >= 7 ? digits.slice(-10) : value;
}

/** Message rows of messenger kinds (mobile-message, kakaotalk-*-message…), not summaries or inventories. */
export function isMessageRow(row: GridRow): boolean {
  const type = (row.artifactType ?? "").toLowerCase();
  return /message/.test(type) && !/summary|database|inventory|candidate/.test(type);
}

function serviceOf(details: Rec, row: GridRow): string {
  const direct = text(details.service) || text(details.app) || text(details.messenger);
  if (direct) return direct;
  const evidence = isRec(details.commercial_uplift_evidence) ? details.commercial_uplift_evidence : {};
  const refs = Array.isArray(evidence.source_refs) ? evidence.source_refs : [];
  for (const ref of refs) {
    const value = text(ref);
    if (value.startsWith("service:")) return value.slice("service:".length);
  }
  const kind = typeof row.fields.kind === "string" ? row.fields.kind : "";
  if (kind.startsWith("kakaotalk")) return "KakaoTalk";
  return row.provider ?? "";
}

function attachmentsOf(sources: Rec[]): string[] {
  const out: string[] = [];
  for (const source of sources) {
    for (const key of ["attachment_name", "attachment", "attachment_path", "media_name", "file_name"]) {
      const value = text(source[key]);
      if (value && !out.includes(value)) out.push(value);
    }
    const list = source.attachments;
    if (Array.isArray(list)) {
      for (const item of list) {
        const value = isRec(item) ? text(item.filename) || text(item.name) || text(item.path) : text(item);
        if (value && !out.includes(value)) out.push(value);
      }
    }
  }
  return out;
}

function directionOf(sources: Rec[]): "outgoing" | "incoming" | null {
  for (const source of sources) {
    const direction = text(source.direction).toLowerCase();
    if (["outgoing", "sent", "out", "send", "발신"].includes(direction)) return "outgoing";
    if (["incoming", "received", "in", "receive", "수신"].includes(direction)) return "incoming";
    for (const key of ["is_from_me", "from_me", "outgoing"]) {
      const flag = source[key];
      if (flag === true || flag === 1 || flag === "1" || flag === "true") return "outgoing";
    }
  }
  return null;
}

export function chatMessageFromRow(row: GridRow): ChatMessage {
  const details = isRec(row.fields.details) ? row.fields.details : {};
  const raw = isRec(details.raw) ? details.raw : {};
  const sources = [details, raw];
  const participants = Array.isArray(details.participants)
    ? details.participants.map(text).filter(Boolean)
    : [];
  const explicitId = firstText(sources, [
    "conversation_id",
    "chat_id",
    "thread_id",
    "chatroom_id",
    "room_id",
  ]);
  const title = firstText(sources, ["conversation_title", "conversation_name", "chat_name", "room_name"]);
  const counterpart = text(details.counterpart);
  const direction = directionOf(sources);
  const people = participants.length ? participants : [counterpart].filter(Boolean);
  const fallback = people.join(", ") || baseName(row.sourcePath) || "대화";
  const conversationId =
    explicitId || title || [...new Set(people.map(personKey))].sort().join(", ") || fallback;
  const label = title || explicitId || fallback;
  const database = (row.artifactType ?? "").toLowerCase().startsWith("kakaotalk-")
    ? text(details.source_path) || row.sourcePath || ""
    : "";
  // WHY: evidence: two exports are two devices (mobile.py `export_of`); the same person or thread number on both is not one conversation.
  const acquisition = text(details.mobile_acquisition_root) || text(details.cloud_export_root);
  const device = acquisition || (explicitId || title || !people.length ? "" : (row.sourcePath ?? ""));
  return {
    row,
    conversationId,
    conversationLabel: isUnresolvedId(label) ? `${label} ${UNRESOLVED_NAME_HINT}` : label,
    store: [text(details.user), database, device].filter(Boolean).join("\n"),
    service: serviceOf(details, row),
    sender:
      firstText(sources, ["sender", "sender_name", "from", "author", "user_name", "remotejid"]) ||
      (direction === "incoming" ? counterpart : ""),
    recipient:
      firstText(sources, ["recipient", "to", "receiver"]) || (direction === "outgoing" ? counterpart : ""),
    counterpart,
    timestamp: text(details.timestamp) || text(raw.timestamp) || text(raw.date) || row.timestamp || null,
    text:
      firstText(sources, ["message_text", "message_text_preview", "message", "text", "body", "content"]) ||
      row.title,
    attachments: attachmentsOf(sources),
    outgoing: direction === "outgoing",
  };
}

/** WHY: `Date.parse` reads text without an offset on the clock of the examiner's PC, so the order would depend on that PC. */
function timeValue(value: string | null): number | null {
  return parseInstant(value)?.getTime() ?? null;
}

/** WHY: evidence conversation: Timed messages in time order; one without a time stays behind the message it follows in the source. */
function inTimeOrder(messages: readonly ChatMessage[]): ChatMessage[] {
  const leading: ChatMessage[] = [];
  const timed: { at: number; messages: ChatMessage[] }[] = [];
  for (const message of messages) {
    const at = timeValue(message.timestamp);
    if (at !== null) timed.push({ at, messages: [message] });
    else (timed.at(-1)?.messages ?? leading).push(message);
  }
  timed.sort((a, b) => a.at - b.at);
  return [...leading, ...timed.flatMap((group) => group.messages)];
}

function accountOf(store: string): string {
  const user = store.match(/[\\/]Users[\\/]([^\\/\n]+)[\\/](?:AppData|Library)[\\/]/i)?.[1] ?? "";
  const folder = store.match(/[\\/]users[\\/]([0-9a-f]{40}[^\\/\n]*)/i)?.[1] ?? "";
  return (
    [user, folder].filter(Boolean).join(" · ") ||
    store
      .split("\n")
      .map((part) => shownPath(part))
      .join(" · ")
  );
}

/**
 * WHY: evidence conversation: Group message rows into conversations. Messages are in time order
 * (`inTimeOrder`); conversations are newest-first, then by label.
 */
export function groupConversations(rows: readonly GridRow[]): Conversation[] {
  const map = new Map<string, Conversation>();
  rows.forEach((row) => {
    if (!isMessageRow(row)) return;
    const message = chatMessageFromRow(row);
    // WHY: the evidence can hold two accounts of one room; both chatLogs databases then carry the same room id.
    const id = message.store ? `${message.conversationId}\n${message.store}` : message.conversationId;
    let conversation = map.get(id);
    if (!conversation) {
      conversation = {
        id,
        label: message.conversationLabel,
        service: message.service,
        participants: [],
        messages: [],
        lastTimestamp: null,
      };
      map.set(id, conversation);
    }
    conversation.messages.push(message);
  });
  const conversations = [...map.values()];
  // WHY: evidence conversation: One person written two ways on two devices also needs the store beside the name.
  const nameOf = (conversation: Conversation) =>
    conversation.messages[0]?.conversationId ?? conversation.label;
  const labelCounts = new Map<string, number>();
  for (const conversation of conversations)
    for (const name of new Set([conversation.label, nameOf(conversation)]))
      labelCounts.set(name, (labelCounts.get(name) ?? 0) + 1);
  for (const conversation of conversations) {
    const store = conversation.messages[0]?.store;
    const shared = [conversation.label, nameOf(conversation)].some(
      (name) => (labelCounts.get(name) ?? 0) > 1,
    );
    if (store && shared) {
      conversation.label = `${conversation.label}: ${accountOf(store)}`;
    }
    conversation.messages = inTimeOrder(conversation.messages);
    // Participants in order of first appearance in the conversation.
    for (const message of conversation.messages) {
      for (const name of [message.sender, message.recipient, message.counterpart]) {
        if (name && !conversation.participants.includes(name)) conversation.participants.push(name);
      }
    }
    conversation.lastTimestamp =
      conversation.messages.filter((message) => timeValue(message.timestamp) !== null).at(-1)?.timestamp ??
      null;
  }
  return conversations.sort((a, b) => {
    const ta = timeValue(a.lastTimestamp) ?? -1;
    const tb = timeValue(b.lastTimestamp) ?? -1;
    return tb - ta || a.label.localeCompare(b.label);
  });
}

export interface TextPart {
  text: string;
  hit: boolean;
}

/** Query terms for highlighting (whitespace/comma separated, ≥ 1 char). */
export function highlightTerms(query: string | undefined): string[] {
  return (query ?? "")
    .split(/[\s,]+/)
    .map((t) => t.replace(/^"+|"+$/g, ""))
    .filter(Boolean);
}

/** Split `value` into plain / matched parts for every term (case-insensitive). */
export function highlightParts(value: string, terms: readonly string[]): TextPart[] {
  if (!value) return [];
  if (terms.length === 0) return [{ text: value, hit: false }];
  const escaped = [...terms]
    .sort((a, b) => b.length - a.length)
    .map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const pattern = new RegExp(`(${escaped.join("|")})`, "gi");
  const parts: TextPart[] = [];
  let last = 0;
  for (const match of value.matchAll(pattern)) {
    const at = match.index ?? 0;
    if (!match[0]) continue;
    if (at > last) parts.push({ text: value.slice(last, at), hit: false });
    parts.push({ text: match[0], hit: true });
    last = at + match[0].length;
  }
  if (last < value.length) parts.push({ text: value.slice(last), hit: false });
  return parts;
}

export function messageMatches(message: ChatMessage, terms: readonly string[]): boolean {
  if (terms.length === 0) return false;
  const hay = `${message.text}\n${message.sender}\n${message.attachments.join("\n")}`.toLowerCase();
  return terms.some((t) => hay.includes(t.toLowerCase()));
}
