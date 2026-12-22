export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "알 수 없는 오류";
}
