/** WHY: evidence tree: 탐색 트리: a saved search runs its own keywords; a live run's polling never reopens what was closed. */
import { act, cleanup, fireEvent, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { DEFAULT_SEARCH_OPTIONS } from "../../api/keywordPacks";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { useSearchState } from "../case/searchState";
import { mockFetch, renderWithQuery } from "../case/testUtils";
import { EvidenceTree } from "./EvidenceTree";
import type { TreeModelNode } from "./model/types";
import { useTreeView } from "./useTreeView";

function go(hash: string) {
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
}

beforeEach(() => go(""));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  useSearchState.setState({ options: DEFAULT_SEARCH_OPTIONS });
});

it("a saved search opens with its keywords in the address, so the list runs it", async () => {
  mockFetch({
    "GET /api/runs": { runs: [{ run_id: "r1", status: "completed" }] },
    "GET /api/runs/r1/summary": { summary: { counts: {} } },
    "GET /api/runs/r1/tree": { run_id: "r1", nodes: [] },
    "GET /api/runs/r1/review-counts": { run_id: "r1", database: "/o/case.db", case_id: "c", exists: true },
    "POST /api/case-db/saved-searches/list": {
      saved_searches: [{ name: "급여", keywords: ["급여 대장", "password"] }],
    },
  });
  renderWithQuery(<EvidenceTree runId="r1" />);
  fireEvent.change(await screen.findByRole("searchbox", { name: "왼쪽 패널에서 찾기" }), {
    target: { value: "급여" },
  });
  fireEvent.click(await screen.findByRole("treeitem", { name: /급여/ }));
  await waitFor(() => expect(useAppStore.getState().route.collection).toBe("search"));
  expect(useAppStore.getState().route.q).toBe('"급여 대장" password');
});

it("a domain the analyst closed stays closed when the live counts change", () => {
  go("#/case/r1/explore/docs");
  const model = (count: number): TreeModelNode[] => [
    {
      id: "views",
      label: "전체 보기",
      route: { collection: "files" },
      noSelect: true,
      toggleOnly: true,
      children: [{ id: "docs", label: "문서", count, route: { collection: "docs" } }],
    },
  ];
  const { result, rerender } = renderHook(({ count }) => useTreeView("r1", model(count)), {
    initialProps: { count: 1 },
  });
  expect(result.current.isNodeOpen("views")).toBe(true);
  act(() => result.current.toggle("views", false));
  expect(result.current.isNodeOpen("views")).toBe(false);
  rerender({ count: 2 });
  expect(result.current.isNodeOpen("views")).toBe(false);
});
