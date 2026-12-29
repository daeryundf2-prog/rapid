import type { ServerSort } from "../../../contracts/collection";

export const UNTITLED_MAIL = "제목 없는 메일";

const MESSAGE_TYPES: ReadonlySet<string> = new Set(["email-message", "cloud-mail"]);

export const MAIL_DEFAULT_SORT: ServerSort = { key: "timestamp", order: "asc" };

export function isMailMessage(type: string | null | undefined): boolean {
  return MESSAGE_TYPES.has(type ?? "");
}

export function mailsOnly(types: readonly string[] | undefined): boolean {
  return Boolean(types?.length) && (types as readonly string[]).every(isMailMessage);
}

const ITEM_KIND_LABELS: Readonly<Record<string, string>> = {
  message: "메일",
  mailbox: "메일함",
  meeting: "회의 요청",
  appointment: "일정",
  contact: "연락처",
  "distribution-list": "메일 그룹",
  task: "할 일",
  note: "메모",
  journal: "업무 일지",
};

export function mailItemLabel(itemKind: unknown): string | null {
  if (typeof itemKind !== "string" || !itemKind) return null;
  return ITEM_KIND_LABELS[itemKind] ?? "Outlook 항목";
}

export function mailItemTitle(row: Record<string, unknown>): string | null {
  if (typeof row.title === "string" && row.title.trim() && mailItemLabel(row.item_kind)) return row.title;
  return row.item_kind === "message" || row.item_kind === "meeting" ? UNTITLED_MAIL : null;
}

/** WHY: a Date header without a time zone (RFC 5322) is a wall clock that must not be converted. */
export function mailTimeZone(value: unknown): string | null {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T[\d:.]+$/.test(value) ? "local-unknown" : null;
}

export function mailTimeKind(details: Record<string, unknown>, from: string): string {
  if (from === "timestamp") {
    if (typeof details.timestamp_kind === "string" && details.timestamp_kind) return details.timestamp_kind;
    return "recorded";
  }
  if (from === "received_at") return "received";
  if (from === "delivery_time") return "delivered";
  if (from === "sent_at" && !details.submit_time && details.delivery_time === details.sent_at)
    return "delivered";
  return "sent";
}

export function mailTimeMeaning(details: Record<string, unknown>, from: string): string {
  const kind = mailTimeKind(details, from);
  if (kind === "received") return "받은 시각";
  if (kind === "delivered") return "배달 시각";
  if (kind === "mailbox-item-created") return "사서함 항목 생성 시각";
  if (kind !== "sent") return "기록 시각";
  if (from === "timestamp" && details.timestamp_source === "date") return "보낸 시각(내보내기의 날짜 열)";
  if (from === "timestamp" && details.timestamp_source !== "date_header") return "보낸 시각";
  if (details.submit_time && (from === "submit_time" || details.submit_time === details.sent_at))
    return "보낸 시각(제출)";
  return "Date 헤더(보낸 쪽이 적은 시각)";
}

export const MAIL_TIME_HINT = "발송 시각이 없으면 배달 시각이나 사서함에 기록된 시각을 표시합니다.";

/**
 * WHY: Outlook evidence also has a comma inside a Latin display name ("Kim, Chulsoo <kim@…>"): such
 * a part belongs to the name of the `<…>` address right after it.
 */
export function addressList(text: string): string[] {
  const parts: { text: string; separator: string }[] = [];
  let current = "";
  let quoted = false;
  let bracket = false;
  const push = (separator: string) => {
    if (current.trim()) parts.push({ text: current.trim(), separator });
    current = "";
  };
  for (const char of text) {
    if (char === '"' && !bracket) quoted = !quoted;
    else if (!quoted && char === "<") bracket = true;
    else if (!quoted && char === ">") bracket = false;
    if (!quoted && !bracket && (char === "," || char === ";")) push(char);
    else current += char;
  }
  push("");
  const people: string[] = [];
  let name = "";
  parts.forEach((part, index) => {
    const next = parts[index + 1];
    const whole = name + part.text;
    if (
      part.separator === "," &&
      /^[\p{Script=Latin}\s.'-]+$/u.test(part.text) &&
      next &&
      /^[^@<]*[^@<\s][^@<]*</.test(next.text)
    ) {
      name = `${whole}, `;
      return;
    }
    people.push(whole);
    name = "";
  });
  return people;
}

export function peopleText(text: string): string {
  const people = addressList(text);
  const [first] = people;
  if (!first || people.length < 2) return text;
  const name = first
    .replace(/<[^<>]*>\s*$/, "")
    .trim()
    .replace(/^"(.*)"$/, "$1");
  return `${name || first.replace(/^<|>$/g, "")} 외 ${people.length - 1}명`;
}

export function folderName(path: string): string {
  return path.split("/").filter(Boolean).pop() ?? path;
}
