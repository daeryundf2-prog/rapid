/** WHY: format: Windows' "경로로 복사" puts a path in quotation marks, which are not part of it. */
export function typedPath(text: string): string {
  return /^\s*"[^"]*"\s*$/.test(text) ? text.trim().slice(1, -1) : text;
}
