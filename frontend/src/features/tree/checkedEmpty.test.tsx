import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RunTree } from "../../api/runs";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { EvidenceTree } from "./EvidenceTree";
import { buildTreeModel, filterEmptyNodes } from "./model";
import { flagsSectionNode } from "./model/flags";
import { findTreeNode } from "./model/questions";
import { resetTreePrefs, SHOW_EMPTY_KEY } from "./treePrefs";

function renderWithQuery(ui: ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

beforeEach(() => {
  window.localStorage.removeItem(SHOW_EMPTY_KEY);
  resetTreePrefs();
  window.location.hash = "#/case/r1/explore/files";
  useAppStore.setState({ route: parseHash(window.location.hash) });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("checked-empty 0-count categories (console gap #2)", () => {
  const joinedZeroFlagsTree: RunTree = {
    run_id: "r1",
    root: {},
    nodes: [
      {
        id: "artifacts:windows-system",
        label: "Windows 시스템",
        collection: "artifacts",
        kind: "windows-system",
        count: 5,
        artifact_type_counts: { "task-scheduler-task": 5 },
      },
      {
        id: "artifacts:eventlog",
        label: "이벤트 로그",
        collection: "artifacts",
        kind: "eventlog",
        count: 10,
        artifact_type_counts: { "eventlog-event": 10 },
      },
    ],
    flags: {
      total: 0,
      by_grade: { A: 0, B: 0, C: 0 },
      rules: [{ id: "eventlog.log_cleared", label: "로그 삭제", grade: "A", count: 0 }],
      source: { status: "joined" },
    } as never,
  };

  it("keeps 0-count 특이사항 root, grades and rules visible and enabled with checkedEmpty", () => {
    const flags = flagsSectionNode(joinedZeroFlagsTree);
    expect(flags.hiddenReason).toBeUndefined();
    expect(flags.disabledReason).toBeUndefined();
    expect(flags.checkedEmpty).toBe(true);

    const gradeA = flags.children?.find((n) => n.id === "flags:grade:A");
    expect(gradeA?.hiddenReason).toBeUndefined();
    expect(gradeA?.disabledReason).toBeUndefined();
    expect(gradeA?.checkedEmpty).toBe(true);

    const rule = gradeA?.children?.find((n) => n.id === "flags:rule:eventlog.log_cleared");
    expect(rule?.hiddenReason).toBeUndefined();
    expect(rule?.disabledReason).toBeUndefined();
    expect(rule?.checkedEmpty).toBe(true);
  });

  it("keeps checked 0-count 침해사고 categories visible while still hiding uncollected domains", () => {
    const model = buildTreeModel({
      summary: {
        summary: {
          counts: {
            validation_issues: 0,
            outputs: 3,
            artifacts: 15,
            docs: 0,
            files: 5,
            timeline_events: 10,
            review_items: 0,
            indicators: 0,
          },
        },
      },
      tree: joinedZeroFlagsTree,
    });
    const filtered = filterEmptyNodes(model, false);
    const incident = findTreeNode(filtered.nodes, "domain:incident");
    expect(incident).toBeTruthy();
    expect(incident?.hiddenReason).toBeUndefined();
    expect(incident?.checkedEmpty).toBe(true);

    const webshell = incident?.children?.find((n) => n.id === "domain:incident:ir-webshell");
    expect(webshell).toBeTruthy();
    expect(webshell?.hiddenReason).toBeUndefined();
    expect(webshell?.disabledReason).toBeUndefined();
    expect(webshell?.checkedEmpty).toBe(true);

    const location = findTreeNode(filtered.nodes, "domain:location");
    expect(location).toBeUndefined();
  });

  it("renders gray '검사함 · 없음' in EvidenceTree and allows clicking without disabling", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "http://localhost").pathname;
        if (path.endsWith("/summary")) {
          return new Response(
            JSON.stringify({
              summary: {
                counts: {
                  validation_issues: 0,
                  outputs: 3,
                  artifacts: 15,
                  docs: 0,
                  files: 5,
                  timeline_events: 10,
                  review_items: 0,
                  indicators: 0,
                },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (path.endsWith("/tree")) {
          return new Response(JSON.stringify(joinedZeroFlagsTree), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(JSON.stringify({ analyses: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }),
    );

    renderWithQuery(<EvidenceTree runId="r1" />);
    const flagsNode = await screen.findByTestId("tree-node-flags");
    await waitFor(() => expect(flagsNode.textContent).toContain("검사함 · 없음"));
    expect(flagsNode.classList.contains("is-checked-empty")).toBe(true);
    expect(flagsNode.getAttribute("aria-disabled")).toBeNull();

    fireEvent.click(flagsNode.querySelector(".case-tree-twisty") as Element);
    const gradeA = await screen.findByTestId("tree-node-flags:grade:A");
    expect(gradeA.textContent).toContain("검사함 · 없음");
    expect(gradeA.getAttribute("aria-disabled")).toBeNull();
    fireEvent.click(gradeA);
    expect(window.location.hash).toContain("flag_grade=A");
  });
});
