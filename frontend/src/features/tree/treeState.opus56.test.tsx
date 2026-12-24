import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { RunTree } from "../../api/runs";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { flagsSectionNode } from "./model";
import { useTreeData } from "./useTreeModel";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function treeData() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
  return renderHook(() => useTreeData("r1"), { wrapper });
}

describe("tree state when a source did not answer", () => {
  it("a failed analysis list is unknown, not a run without analyses", async () => {
    installFetch({ "/analyses": () => jsonResponse({ detail: "읽기 실패" }, 500) });
    const { result } = treeData();
    await waitFor(() => expect(result.current.treeSettled).toBe(true));
    expect(result.current.analyses).toBeUndefined();
  });

  it("an answered empty analysis list stays a known empty list", async () => {
    installFetch({ "/analyses": () => jsonResponse({ analyses: [] }) });
    const { result } = treeData();
    await waitFor(() => expect(result.current.analyses).toEqual([]));
  });
});

describe("특이사항 zeros of a partly read evidence set", () => {
  const flagsTree = (source: Record<string, unknown>): RunTree => ({
    run_id: "r1",
    root: {},
    nodes: [],
    flags: {
      total: 0,
      by_grade: { A: 0, B: 0, C: 0 },
      rules: [{ id: "eventlog.log_cleared", label: "로그 삭제", grade: "A", count: 0 }],
      source: { status: "joined", ...source },
    } as never,
  });

  it("a source that was not read is not shown as checked and empty", () => {
    const root = flagsSectionNode(
      flagsTree({ coverage: "partial", incomplete_sources: ["eventlog"], reason: "시간 초과" }),
    );
    const grade = root.children?.[0];
    for (const node of [root, grade, grade?.children?.[0]]) {
      expect(node?.checkedEmpty).toBeUndefined();
      expect(node?.note).toContain("일부 소스를 읽지 못했습니다");
    }
  });

  it("a complete set still reads as checked and empty", () => {
    expect(flagsSectionNode(flagsTree({ coverage: "complete" })).checkedEmpty).toBe(true);
  });
});
