/**
 * WHY: evidence: `JSON.parse` rounds integers above 2^53 (file IDs, USNs, SQLite 64-bit values, message ids). Read here
 * they are a BigInt with every digit, and `JSON.stringify` writes them back as the same JSON number.
 */

export type EvidenceNumber = number | bigint;

declare global {
  interface BigInt {
    toJSON(): unknown;
  }
  interface JSON {
    rawJSON?(text: string): unknown;
  }
}

BigInt.prototype.toJSON = function toJSON(this: bigint): unknown {
  // WHY: format: a browser without JSON.rawJSON cannot write such a JSON number; its digits then stay whole as text.
  return JSON.rawJSON?.(String(this)) ?? String(this);
};

export function isEvidenceNumber(value: unknown): value is EvidenceNumber {
  return typeof value === "bigint" || (typeof value === "number" && Number.isFinite(value));
}

export function evidenceNumberOf(text: string): EvidenceNumber | null {
  const digits = text.trim();
  if (!digits) return null;
  const value = Number(digits);
  if (Number.isInteger(value) && !Number.isSafeInteger(value) && /^(?:-?\d+|0x[0-9a-f]+)$/i.test(digits))
    return BigInt(digits);
  return Number.isFinite(value) ? value : null;
}

/** WHY: format: 2^53 has 16 digits, so an integer that a JSON number may round has at least as many. */
const LONG_INTEGER = /(?<=[:,[\s])-?\d{16,}(?=[\s,\]}])/g;

function isEscaped(text: string, quote: number): boolean {
  let first = quote;
  while (text[first - 1] === "\\") first -= 1;
  return (quote - first) % 2 === 1;
}

export function parseExactJson(text: string): unknown {
  let mark = "@integer:";
  while (text.includes(mark)) mark = `@${mark}`;
  const parts: string[] = [];
  let copied = 0;
  let inString = false;
  let quote = text.indexOf('"');
  for (const { 0: digits, index } of text.matchAll(LONG_INTEGER)) {
    while (quote !== -1 && quote < index) {
      if (!inString || !isEscaped(text, quote)) inString = !inString;
      quote = text.indexOf('"', quote + 1);
    }
    if (inString || Number.isSafeInteger(Number(digits))) continue;
    parts.push(text.slice(copied, index), `"${mark}${digits}"`);
    copied = index + digits.length;
  }
  if (parts.length === 0) return JSON.parse(text);
  parts.push(text.slice(copied));
  const root = { value: JSON.parse(parts.join("")) as unknown };
  const open: Record<string, unknown>[] = [root];
  for (let node = open.pop(); node; node = open.pop()) {
    for (const key of Object.keys(node)) {
      const value = node[key];
      if (typeof value === "string") {
        if (value.startsWith(mark)) node[key] = BigInt(value.slice(mark.length));
      } else if (typeof value === "object" && value !== null) open.push(value as Record<string, unknown>);
    }
  }
  return root.value;
}
