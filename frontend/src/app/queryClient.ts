import { QueryClient } from "@tanstack/react-query";

export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (error instanceof Error && "status" in error) {
    const status = (error as { status: unknown }).status;
    if (typeof status === "number" && status >= 400 && status < 500) return false;
  }
  return failureCount < 2;
}

export function createAppQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: shouldRetryQuery,
        staleTime: 2_000,
      },
    },
  });
}
