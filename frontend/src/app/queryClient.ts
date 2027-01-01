import {
  type InvalidateOptions,
  type InvalidateQueryFilters,
  type Query,
  QueryClient,
} from "@tanstack/react-query";

export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (error instanceof Error && "status" in error) {
    const status = (error as { status: unknown }).status;
    if (typeof status === "number" && status >= 400 && status < 500) return false;
  }
  return failureCount < 2;
}

class AppQueryClient extends QueryClient {
  /**
   * WHY: evidence: the library lets a first read that is on its way finish and counts its answer as new (query-core `Query.fetch`).
   * That answer can be older than the change that made the lists invalid, so such a read is done again after it.
   */
  override async invalidateQueries(
    filters: InvalidateQueryFilters = {},
    options: InvalidateOptions = {},
  ): Promise<void> {
    const firstReads = this.getQueryCache()
      .findAll({ ...filters, fetchStatus: "fetching" } as Parameters<
        ReturnType<QueryClient["getQueryCache"]>["findAll"]
      >[0])
      .filter((query) => query.state.data === undefined);
    const again = firstReads.map(async (query: Query) => {
      await query.promise?.catch(() => undefined);
      await super.invalidateQueries({ ...filters, predicate: (other) => other === query }, options);
    });
    await Promise.all([super.invalidateQueries(filters, options), ...again]);
  }
}

export function createAppQueryClient(): QueryClient {
  return new AppQueryClient({
    defaultOptions: {
      queries: {
        retry: shouldRetryQuery,
        staleTime: 2_000,
      },
    },
  });
}
