/**
 * WHY: evidence names need not be valid Unicode (rule: rapidtriage/core/evidence_text.py). The API sends an unpaired surrogate as its JSON escape, so the string here is the original one.
 * A browser draws it as U+FFFD, a file it writes holds U+FFFD, and a URL cannot hold it at all.
 */

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/** WHY: `doc%ud800.txt` can be a real evidence name, so an escaped one carries this mark. */
export const INVALID_UNICODE_MARK = "name_invalid_unicode";

export function isInvalidUnicode(text: string): boolean {
  return text.search(LONE_SURROGATE) >= 0;
}

/** WHY: UTF-8 encoding turns an unpaired surrogate into U+FFFD; `%ud800` is the form of every plain-text output. */
export function plainText(text: string): string {
  return text.replace(LONE_SURROGATE, (unit) => `%u${unit.charCodeAt(0).toString(16)}`);
}

/** WHY: a URL cannot hold such an evidence path; the API reads its JSON string back exactly. */
export function pathArgument(path: string): string {
  return isInvalidUnicode(path) ? JSON.stringify(path) : path;
}
