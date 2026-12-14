import { renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetArtifactCountsCache } from "../../api/collections";
import type { CollectionQuery } from "../../contracts/collection";
import { installFetch, jsonResponse, queryWrapper, resetGridStore } from "./testSupport";
import { PAGE_SIZE, useCollectionQuery } from "./useCollectionQuery";

beforeEach(() => {
  resetGridStore();
  resetArtifactCountsCache();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("useCollectionQuery rawQuery memoization dependencies (review #11)", () => {
  it("re-queries when artifactTypes, pathContains, flags, flagGrade, fields, channels, or channelGroups change", async () => {
    const calls = installFetch({
      "/artifacts": () => jsonResponse({ rows: [], total: 0, offset: 0, limit: PAGE_SIZE }),
    });
    const { wrapper } = queryWrapper();
    const base: CollectionQuery = {
      ref: { id: "artifacts", kind: "eventlog" },
      offset: 0,
      limit: PAGE_SIZE,
    };

    const { rerender } = renderHook(
      ({ q }: { q: CollectionQuery }) => useCollectionQuery(q, { runId: "run-1" }),
      { initialProps: { q: base }, wrapper },
    );

    await waitFor(() => expect(calls.length).toBe(1));

    const cases: Array<[Partial<CollectionQuery>, string, string]> = [
      [{ artifactTypes: ["evtx"] }, "artifact_type", "evtx"],
      [{ pathContains: "System32" }, "path_contains", "System32"],
      [{ flags: ["R-1"] }, "flag", "R-1"],
      [{ flagGrade: "A" }, "flag_grade", "A"],
      [{ fields: { service: ["Slack"] } }, "service", "Slack"],
      [{ channels: ["Security"] }, "channel", "Security"],
      [{ channelGroups: ["security"] }, "channel_group", "security"],
    ];

    for (const [patch, param, expected] of cases) {
      rerender({ q: { ...base, ...patch } });
      await waitFor(() => {
        const last = calls.at(-1)?.url ?? "";
        expect(new URL(last, "http://x").searchParams.get(param)).toBe(expected);
      });
    }
  });

  it("re-queries when analysis detailFilters change", async () => {
    const calls = installFetch({
      "/analysis/": () => jsonResponse({ rows: [], total: 0, offset: 0, limit: PAGE_SIZE }),
    });
    const { wrapper } = queryWrapper();
    const base: CollectionQuery = {
      ref: { id: "analysis", kind: "ntfs-meta", analysisId: "a1" },
      offset: 0,
      limit: PAGE_SIZE,
    };

    const { rerender } = renderHook(
      ({ q }: { q: CollectionQuery }) => useCollectionQuery(q, { runId: "run-1" }),
      { initialProps: { q: base }, wrapper },
    );

    await waitFor(() => expect(calls.length).toBe(1));

    rerender({ q: { ...base, detailFilters: { source: ["timestamp-mismatch"] } } });
    await waitFor(() => {
      const last = calls.at(-1)?.url ?? "";
      expect(new URL(last, "http://x").searchParams.get("source")).toBe("timestamp-mismatch");
    });
  });
});
