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

export function baseHeaders(token: string): Record<string, string> {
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

/** Preserve SQLite integer literals before JSON.parse can round two different IDs together.
 * Consume whole JSON strings and floating-point tokens so their digits are never rewritten. */
export function parseRecordJson(text: string, tablePage = true): unknown {
  if (!/\d{16}/.test(text)) return JSON.parse(text);
  // Outside a SQLite table, only change the type of SQLite locator fields.
  const tokens =
    /("(?:rowid|source_rowid|source_row_id)"\s*:\s*)?(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|"(?:[^"\\]|\\.)*"/g;
  const exact = text.replace(tokens, (token, key: string | undefined, literal: string | undefined) => {
    if (
      !literal ||
      (!tablePage && !key) ||
      !/^-?\d{16,}$/.test(literal) ||
      Number.isSafeInteger(Number(literal))
    )
      return token;
    return (key ?? "") + JSON.stringify(literal);
  });
  return JSON.parse(exact);
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = authToken();
  const response = await fetch(path, {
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
  const tablePage = /\/source-sqlite-table(?:\?|$)/.test(path);
  if (
    hasJson &&
    (tablePage || /\/(?:artifacts|timeline|search(?:\/query)?|analyses\/[^/]+\/rows)(?:\?|$)/.test(path))
  )
    return parseRecordJson(await response.text(), tablePage) as T;
  return (hasJson ? response.json() : response.text()) as Promise<T>;
}

/**
 * Authenticated raw fetch for binary/streamed bodies (the token rides only in
 * a header, so `<a href>`/`<img src>` cannot load originals). Non-2xx → ApiError.
 */
export async function apiResponse(path: string, init: { signal?: AbortSignal } = {}): Promise<Response> {
  const token = authToken();
  const response = await fetch(path, {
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

export interface DownloadedFile {
  filename: string;
  sha256: string | null;
  recorded: boolean;
}

/** Fetch an authenticated file (the token header cannot ride on a plain link) and hand it to the browser as a download. */
export async function downloadFile(path: string, fallbackName: string): Promise<string> {
  return (await downloadFileWithDigest(path, fallbackName)).filename;
}

export async function downloadFileWithDigest(path: string, fallbackName: string): Promise<DownloadedFile> {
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
  return {
    filename,
    sha256: response.headers.get("x-rapidtriage-sha256"),
    recorded: response.headers.get("x-rapidtriage-recorded") === "yes",
  };
}
