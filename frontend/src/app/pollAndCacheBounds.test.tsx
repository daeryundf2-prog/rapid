import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  artifactPagingCacheStats,
  fetchArtifactsPage,
  MAX_ARTIFACT_PAGING_CACHES,
  MAX_CURSOR_QUERIES_PER_RUN,
  resetArtifactCountsCache,
} from "../api/collections";
import { ACTIVE_POLL_MS, IDLE_POLL_MS, RUNS_QUERY_KEY, runsPollInterval } from "../api/runsProgress";
import {
  MAX_REPORTED_LOADS,
  markReportedLoad,
  reportedLoadsSize,
  resetReportedLoads,
} from "../features/grid/useCollectionQuery";
import { resetAppStore, useAppStore } from "../state/store";
import { App } from "./App";
import { registerAppSlots } from "./registerSlots";

let layoutRenderCount = 0;

vi.mock("../shell/Layout", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../shell/Layout")>();
  return {
    ...actual,
    Layout: () => {
      layoutRenderCount += 1;
      return actual.Layout();
    },
  };
});

beforeAll(() => {
  if (!("ResizeObserver" in window)) {
    class RO {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
    Object.assign(window, { ResizeObserver: RO });
    Object.assign(globalThis, { ResizeObserver: RO });
  }
  registerAppSlots();
});

afterEach(() => {
  cleanup();
  resetArtifactCountsCache();
  resetReportedLoads();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("App runs polling isolation and cache bounds (review #36)", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/v2/");
    resetAppStore({ route: { runId: null, collection: null } });
  });

  it("does not re-render Layout when /api/runs poll ticks with progress updates", async () => {
    let completedCount = 1;
    let statusCode = 200;
    layoutRenderCount = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const path = String(url).split("?")[0] ?? "";
        if (path === "/api/runs") {
          if (statusCode === 401) {
            return new Response(JSON.stringify({ detail: "unauthorized" }), {
              status: 401,
              headers: { "content-type": "application/json" },
            });
          }
          return new Response(
            JSON.stringify({
              runs: [
                {
                  run_id: "run-poll-1",
                  status: "running",
                  created_at: "2026-01-01T00:00:00Z",
                  request: { root: "D:/evidence/case-poll.E01", mode: "hacking" },
                  progress: {
                    stage: "artifacts",
                    completed_count: completedCount,
                    total_count: 10,
                    error_count: 0,
                  },
                },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }),
    );

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <App />
      </QueryClientProvider>,
    );

    await waitFor(() => expect(useAppStore.getState().runs).toHaveLength(1));
    const rendersAfterInitialLoad = layoutRenderCount;
    expect(rendersAfterInitialLoad).toBeGreaterThan(0);

    for (const next of [2, 3, 4]) {
      completedCount = next;
      await act(async () => {
        await client.refetchQueries({ queryKey: RUNS_QUERY_KEY });
      });
    }

    await waitFor(() => expect(useAppStore.getState().runs[0]?.progress?.completed_count).toBe(4));
    expect(layoutRenderCount).toBe(rendersAfterInitialLoad);
    expect(runsPollInterval(useAppStore.getState().runs)).toBe(ACTIVE_POLL_MS);
    expect(runsPollInterval([])).toBe(IDLE_POLL_MS);

    statusCode = 401;
    await act(async () => {
      await client.refetchQueries({ queryKey: RUNS_QUERY_KEY });
    });
    await waitFor(() => expect(screen.getByTestId("token-gate")).toBeTruthy());

    statusCode = 200;
    await act(async () => {
      await client.refetchQueries({ queryKey: RUNS_QUERY_KEY });
    });
    await waitFor(() => expect(screen.queryByTestId("token-gate")).toBeNull());
  });

  it("caps artifactPagingCaches by run count and per-run cursor query count", async () => {
    const requestedUrls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const strUrl = String(url);
        requestedUrls.push(strUrl);
        return new Response(
          JSON.stringify({
            artifacts: {
              evtx: {
                artifacts: [
                  { record_index: 0, title: "a" },
                  { record_index: 1, title: "b" },
                ],
                total: 10,
              },
            },
            cross_kind: {
              order: [
                ["evtx", 0],
                ["evtx", 1],
              ],
              next_after: "evtx:1:2",
              scanned: 2,
              truncated: false,
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );

    const totalRuns = MAX_ARTIFACT_PAGING_CACHES + 5;
    for (let i = 0; i < totalRuns; i += 1) {
      await fetchArtifactsPage(`run-cap-${i}`, undefined, 0, 2, undefined, undefined, undefined, undefined, [
        "browser_history",
      ]);
    }
    expect(artifactPagingCacheStats().runs).toBe(MAX_ARTIFACT_PAGING_CACHES);

    requestedUrls.length = 0;
    await fetchArtifactsPage("run-cap-0", undefined, 2, 2, undefined, undefined, undefined, undefined, [
      "browser_history",
    ]);
    expect(requestedUrls[0]).not.toContain("after=evtx%3A1%3A2");

    requestedUrls.length = 0;
    await fetchArtifactsPage(
      `run-cap-${totalRuns - 1}`,
      undefined,
      2,
      2,
      undefined,
      undefined,
      undefined,
      undefined,
      ["browser_history"],
    );
    expect(requestedUrls[0]).toContain("after=evtx%3A1%3A2");

    resetArtifactCountsCache();
    for (let i = 0; i < MAX_CURSOR_QUERIES_PER_RUN + 10; i += 1) {
      await fetchArtifactsPage(
        "run-queries-cap",
        undefined,
        0,
        2,
        undefined,
        `filter-${i}`,
        undefined,
        undefined,
        ["browser_history"],
      );
    }
    expect(artifactPagingCacheStats().cursorQueries).toBe(MAX_CURSOR_QUERIES_PER_RUN);
  });

  it("caps reportedLoads at MAX_REPORTED_LOADS using FIFO eviction", () => {
    resetReportedLoads();
    for (let i = 0; i < MAX_REPORTED_LOADS + 25; i += 1) {
      expect(markReportedLoad(`query-${i}`)).toBe(true);
    }
    expect(reportedLoadsSize()).toBe(MAX_REPORTED_LOADS);
    expect(markReportedLoad(`query-${MAX_REPORTED_LOADS + 24}`)).toBe(false);
    expect(markReportedLoad("query-0")).toBe(true);
    expect(reportedLoadsSize()).toBe(MAX_REPORTED_LOADS);
  });
});
