import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { mockFetch, renderWithQuery } from "../case/testUtils";
import { EvidenceTree } from "./EvidenceTree";
import { resetTreePrefs, SHOW_EMPTY_KEY } from "./treePrefs";

function treeRoutes() {
  return {
    "GET /api/runs": { runs: [{ run_id: "r1", status: "completed" }] },
    "GET /api/runs/r1/summary": {
      summary: {
        counts: {
          validation_issues: 0,
          outputs: 2,
          artifacts: 107,
          docs: 0,
          files: 10,
          timeline_events: 5,
          review_items: 0,
          indicators: 1,
        },
      },
    },
    "GET /api/runs/r1/tree": {
      run_id: "r1",
      root: {},
      nodes: [
        {
          id: "artifacts",
          label: "아티팩트",
          count: 107,
          collection: "artifacts",
          children: [
            {
              id: "artifacts-group:system",
              label: "시스템",
              count: 7,
              children: [
                {
                  id: "artifacts:windows-system",
                  label: "Windows 시스템",
                  count: 7,
                  collection: "artifacts",
                  kind: "windows-system",
                  artifact_type_counts: { "webshell-source-candidate": 2, "web-server-log": 5 },
                },
              ],
            },
            {
              id: "artifacts-group:event-log",
              label: "이벤트 로그",
              count: 100,
              children: [
                {
                  id: "artifacts:eventlog",
                  label: "EVTX",
                  count: 100,
                  collection: "artifacts",
                  kind: "eventlog",
                },
              ],
            },
          ],
        },
      ],
    },
    "GET /api/runs/r1/review-counts": {
      run_id: "r1",
      exists: false,
      by_status: {},
      include_in_report: 0,
      report_candidates: 0,
    },
    "GET /api/runs/r1/dashboard": {
      run_id: "r1",
      completed: true,
      profile: { mode: "fraud", description: "", keywords: [] },
      evidence_source: { path: "D:/ev/case1.E01", name: "case1.E01", kind: "image", size_bytes: 1000 },
      exports: [],
    },
  };
}

beforeEach(() => {
  window.location.hash = "";
  useAppStore.getState().syncRouteFromLocation(parseHash(""));
  mockFetch(treeRoutes());
  window.localStorage.setItem(SHOW_EMPTY_KEY, "1");
  resetTreePrefs();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.localStorage.removeItem(SHOW_EMPTY_KEY);
  resetTreePrefs();
});

const item = (name: string) =>
  screen.getByRole("treeitem", { name: new RegExp(`^${name.replace(/[()[\]{}.*+?^$|\\]/g, "\\$&")}`) });

describe("EvidenceTree sibling aria-posinset and aria-setsize", () => {
  it("computes aria-posinset and aria-setsize per sibling group rather than total flattened visible nodes", async () => {
    renderWithQuery(<EvidenceTree runId="r1" />);
    await screen.findByText("case1.E01");

    const allItemsBefore = screen.getAllByRole("treeitem");
    const rootItemsBefore = allItemsBefore.filter((el) => el.getAttribute("aria-level") === "1");
    expect(rootItemsBefore.length).toBeGreaterThan(3);

    fireEvent.click(item("전체 보기"));
    fireEvent.click(item("출처별로 보기"));
    await waitFor(() => expect(item("이벤트 로그").textContent).toContain("100"));
    fireEvent.click(item("이벤트 로그").querySelector(".case-tree-twisty") as Element);

    const allItems = screen.getAllByRole("treeitem");
    const rootItems = allItems.filter((el) => el.getAttribute("aria-level") === "1");
    expect(allItems.length).toBeGreaterThan(rootItems.length);

    expect(rootItems[0]?.getAttribute("aria-posinset")).toBe("1");
    expect(rootItems[0]?.getAttribute("aria-setsize")).toBe(String(rootItems.length));
    expect(rootItems.at(-1)?.getAttribute("aria-posinset")).toBe(String(rootItems.length));
    expect(rootItems.at(-1)?.getAttribute("aria-setsize")).toBe(String(rootItems.length));

    const allFiles = item("전체 파일");
    expect(allFiles.getAttribute("aria-level")).toBe("2");
    expect(allFiles.getAttribute("aria-posinset")).toBe("1");
    expect(Number(allFiles.getAttribute("aria-setsize"))).toBeLessThan(allItems.length);

    const allEvtx = item("전체 이벤트 로그(EVTX·ETL)");
    expect(allEvtx.getAttribute("aria-level")).toBe("3");
    expect(allEvtx.getAttribute("aria-posinset")).toBe("1");
    expect(Number(allEvtx.getAttribute("aria-setsize"))).toBeLessThan(allItems.length);

    fireEvent.change(screen.getByRole("searchbox", { name: "왼쪽 패널에서 찾기" }), {
      target: { value: "웹 서버 로그" },
    });
    for (const label of ["출처별로 보기", "침해사고", "웹 서버 로그"]) {
      const node = item(label);
      expect(node.getAttribute("aria-posinset"), label).toBe("1");
      expect(node.getAttribute("aria-setsize"), label).toBe("1");
    }
  });
});
