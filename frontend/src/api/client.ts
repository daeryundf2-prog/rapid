// Token + fetch plumbing shared by every endpoint wrapper.
//
// Token sources, in priority order:
//   1. `#token=` URL fragment (server prints a launch URL) — moved into
//      sessionStorage and stripped from the address bar immediately.
//   2. sessionStorage (this session's token).
//   3. localStorage `rapidtriage.authToken` (v1 console compatibility — the
//      classic UI stores the token there, so a returning analyst stays signed
//      in when opening /v2).

import { isPopoutWindow } from "../features/viewer/popout/protocol";

const TOKEN_KEY = "rapidtriage.authToken";

/**
 * Random id of this page load, sent as `X-RapidTriage-Session` with every request: the server's
 * local telemetry groups one console session's events by it (no user or machine identity in it).
 */
export const SESSION_ID: string =
  typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
    ? crypto.randomUUID()
    : `s-${Date.now().toString(16)}-${Math.random().toString(16).slice(2, 10)}`;

function baseHeaders(token: string): Record<string, string> {
  return { "X-RapidTriage-Session": SESSION_ID, ...(token ? { "X-RapidTriage-Token": token } : {}) };
}

export class ApiError extends Error {
  readonly status: number;
  readonly detail: unknown;

  constructor(message: string, status: number, detail: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

function safeDecodeToken(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

export function captureFragmentToken(
  hash: string = window.location.hash,
  apply: (token: string) => void = setAuthToken,
  strip: () => void = stripFragment,
): boolean {
  const match = hash.match(/[#&]token=([^&]+)/);
  if (!match?.[1]) return false;
  apply(safeDecodeToken(match[1]));
  strip();
  return true;
}

function stripFragment(): void {
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
}

export function authToken(): string {
  try {
    const current = window.sessionStorage.getItem(TOKEN_KEY);
    if (current) return current;
    /* WHY: the viewer window gets its token from the main window's postMessage only (#14); taking the
       shared legacy key here moved it out of localStorage and left the main window signed out, so its
       next verdict write failed with "missing or invalid RapidTriage auth token" (e2e Q-F3/Q-F4). */
    if (isPopoutWindow()) return "";
    const legacy = window.localStorage.getItem(TOKEN_KEY);
    if (legacy) {
      window.sessionStorage.setItem(TOKEN_KEY, legacy);
      window.localStorage.removeItem(TOKEN_KEY);
      return legacy;
    }
    return "";
  } catch {
    return "";
  }
}

export function setAuthToken(token: string): void {
  try {
    window.sessionStorage.setItem(TOKEN_KEY, token);
    window.localStorage.removeItem(TOKEN_KEY);
  } catch {
    // Storage may be disabled; the caller still sees 401s and can re-enter it.
  }
}

export function clearAuthToken(): void {
  try {
    window.sessionStorage.removeItem(TOKEN_KEY);
    window.localStorage.removeItem(TOKEN_KEY);
  } catch {
    // Ignore storage failures.
  }
}

function fallbackErrorMessage(status?: number): string {
  return typeof status === "number" && status > 0
    ? `요청에 실패했습니다 (HTTP ${status})`
    : "요청에 실패했습니다";
}

export function errorMessageFromDetail(detail: unknown, status?: number): string {
  if (typeof detail === "string") {
    return detail.trim() ? detail : fallbackErrorMessage(status);
  }
  // FastAPI validation errors (422): a list of {msg} — show the messages, never "[object Object]".
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (typeof item === "string") return item.trim();
        if (item && typeof item === "object") {
          if ("msg" in item && typeof (item as { msg?: unknown }).msg === "string")
            return String((item as { msg: string }).msg).trim();
          if ("message" in item && typeof (item as { message?: unknown }).message === "string")
            return String((item as { message: string }).message).trim();
          return "";
        }
        return item == null ? "" : String(item).trim();
      })
      .filter(Boolean);
    if (messages.length) return messages.join(" · ");
    return fallbackErrorMessage(status);
  }
  if (detail && typeof detail === "object") {
    const obj = detail as { message?: unknown; detail?: unknown; error?: unknown };
    for (const candidate of [obj.message, obj.detail, obj.error]) {
      if (typeof candidate === "string" && candidate.trim()) return candidate;
    }
    return fallbackErrorMessage(status);
  }
  if (detail == null) return fallbackErrorMessage(status);
  const text = String(detail).trim();
  return text || fallbackErrorMessage(status);
}

/** WHY: evidence values are 64-bit (FILETIME, file ids, byte offsets); an integer of 16 digits or more may not fit a JS number. */
const LONG_INTEGER = /[[:,]\s*-?\d{16,}\s*[,\]}]/;

/** WHY: messenger ids are 64-bit keys of an evidence database, never quantities; one that fits a JS number must still equal and sort like its neighbours. */
const MESSENGER_ID_FIELDS = [
  "chat_id",
  "log_id",
  "message_id",
  "user_id",
  "author_id",
  "sender_id",
  "contact_id",
];
const NUMERIC_MESSENGER_ID = new RegExp(`"(?:${MESSENGER_ID_FIELDS.join("|")})"\\s*:\\s*-?\\d`);
const ID_FIELD = /(?:^|_)(?:row)?id$|[a-z]I[dD]$/;
const JSON_STRING_OR_NUMBER = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

/**
 * WHY: SQLite rowids, Chrome microsecond times, FILETIME ticks and messenger ids are 64-bit JSON integers; a
 * JS number holds 53 bits, so an evidence value past that was shown rounded. Such an integer keeps its source
 * text, taken from the body itself because older browsers give a JSON reviver no source text. An id field
 * that holds one such value is text in every row of the answer.
 */
export function parseEvidenceJson(text: string): unknown {
  if (!LONG_INTEGER.test(text) && !NUMERIC_MESSENGER_ID.test(text)) return JSON.parse(text);
  const textFields = new Set(MESSENGER_ID_FIELDS);
  let name = "";
  let nameEnd = 0;
  const kept = text.replace(JSON_STRING_OR_NUMBER, (token: string, at: number) => {
    if (token.startsWith('"')) {
      name = token;
      nameEnd = at + token.length;
      return token;
    }
    if (!/^-?\d+$/.test(token) || Number.isSafeInteger(Number(token))) return token;
    if (/^\s*:\s*$/.test(text.slice(nameEnd, Math.min(at, nameEnd + 32)))) {
      const field = JSON.parse(name) as string;
      if (ID_FIELD.test(field)) textFields.add(field);
    }
    return `"${token}"`;
  });
  return JSON.parse(kept, (key: string, value: unknown) =>
    typeof value === "number" && Number.isInteger(value) && textFields.has(key) ? String(value) : value,
  );
}

export const NO_SERVER_REASON = "서버에 연결하지 못했습니다. 서버가 실행 중인지 확인한 뒤 다시 시도하세요.";

export async function fetchFromServer(path: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(path, init);
  } catch (error) {
    if (error instanceof TypeError) throw new Error(NO_SERVER_REASON, { cause: error });
    throw error;
  }
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = authToken();
  const response = await fetchFromServer(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...baseHeaders(token),
      ...(options.headers || {}),
    },
  });
  if (!response.ok) {
    const detail = await response.json().catch(() => ({ detail: response.statusText }));
    const raw = (detail as { detail?: unknown }).detail ?? detail;
    throw new ApiError(errorMessageFromDetail(raw, response.status), response.status, raw);
  }
  const contentType = response.headers.get("content-type") || "";
  const hasJson = response.status !== 204 && contentType.includes("application/json");
  return (hasJson ? parseEvidenceJson(await response.text()) : response.text()) as Promise<T>;
}

/**
 * Authenticated raw fetch for binary/streamed bodies (the token rides only in
 * a header, so `<a href>`/`<img src>` cannot load originals). Non-2xx → ApiError.
 */
export async function apiResponse(path: string, init: { signal?: AbortSignal } = {}): Promise<Response> {
  const token = authToken();
  const response = await fetchFromServer(path, {
    headers: baseHeaders(token),
    signal: init.signal,
  });
  if (!response.ok) {
    const detail = await response.json().catch(() => ({ detail: response.statusText }));
    const raw = (detail as { detail?: unknown }).detail ?? detail;
    throw new ApiError(errorMessageFromDetail(raw, response.status), response.status, raw);
  }
  return response;
}

/** Characters a Windows client cannot put in a file name (the console is used remotely from Windows). */
const UNSAFE_IN_FILENAME = /[\\/:*?"<>|]/g;

/**
 * Download name from a Content-Disposition header. Starlette sends a non-ASCII name only as
 * RFC 5987 `filename*=utf-8''…`, so a Korean or spaced name must be read from there first; the
 * quoted `filename=` form is the ASCII fallback.
 */
export function downloadNameFromDisposition(disposition: string, fallbackName: string): string {
  const extended = disposition.match(/filename\*\s*=\s*[^']*'[^']*'([^;]+)/i);
  const plain = disposition.match(/filename\s*=\s*(?:"([^"]*)"|([^";]+))/i);
  const raw = (extended?.[1] ?? plain?.[1] ?? plain?.[2] ?? "").trim();
  if (!raw) return fallbackName;
  let name = raw;
  try {
    name = decodeURIComponent(raw);
  } catch {
    name = raw;
  }
  const printable = [...name].filter((character) => (character.codePointAt(0) ?? 0) >= 0x20).join("");
  // `/` and `\` are already replaced, so "../x" cannot traverse; a name of only dots is the
  // remaining bad case. A leading dot is kept: ".bash_history" must save under its own name.
  const safe = printable.replace(UNSAFE_IN_FILENAME, "_").trim();
  if (/^\.+$/.test(safe)) return fallbackName;
  return safe || fallbackName;
}

/** Fetch an authenticated file (the token header cannot ride on a plain link) and hand it to the browser as a download. */
export async function downloadFile(path: string, fallbackName: string): Promise<string> {
  const response = await apiResponse(path);
  const disposition = response.headers.get("content-disposition") || "";
  const filename = downloadNameFromDisposition(disposition, fallbackName);
  const blob = await response.blob();
  // WHY: evidence HTML/SVG must be downloaded as raw bytes so its blob: URL cannot run as an active document.
  const url = URL.createObjectURL(blob.slice(0, blob.size, "application/octet-stream"));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
  return filename;
}
