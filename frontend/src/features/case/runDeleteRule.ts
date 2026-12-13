export function runDeleteBlockedReason(status: string): string | undefined {
  return status === "queued" || status === "running" ? "실행 중인 런은 먼저 취소해야 합니다" : undefined;
}
