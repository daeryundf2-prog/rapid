import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { Component, type ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { familyForKind, resetKindTypeCounts, setCatalog } from "../flags/catalog";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import { installFetch, jsonResponse, queryWrapper, renderWithClient, resetGridStore } from "./testSupport";

class SilentBoundary extends Component<{ children: ReactNode }, { caught: boolean }> {
  state = { caught: false };
  static getDerivedStateFromError() {
    return { caught: true };
  }
  render() {
    return this.state.caught ? <div data-testid="caught" /> : this.props.children;
  }
}

function ThrowInRender(): null {
  throw new Error("abort-commit");
}

const CUSTOM_CATALOG = {
  version: "test-1",
  families: [
    {
      id: "custom-fam",
      label: "커스텀",
      types: ["custom-msg"],
      core_columns: [{ key: "msg", label: "메시지" }],
      aux_columns: [],
      rules: [],
    },
  ],
  rules: [],
};

const TREE_PAYLOAD = {
  nodes: [
    {
      id: "artifacts:custom-kind",
      label: "커스텀",
      collection: "artifacts",
      kind: "custom-kind",
      count: 10,
      artifact_type_counts: {
        "custom-msg": 8,
        "other-type": 2,
      },
    },
  ],
};

beforeEach(() => {
  resetGridStore();
  resetKindTypeCounts();
  setCatalog(CUSTOM_CATALOG, "fallback");
  useGridLocalStore.setState({
    route: { runId: "run-1", collection: { id: "artifacts", kind: "custom-kind" }, q: "", rowRef: null },
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  resetKindTypeCounts();
  setCatalog(null);
});

describe("DataGrid noteKindTypeCounts side effect isolation (review #32)", () => {
  it("does not mutate module-global kindTypeCounts when a render aborts before commit", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    installFetch({
      "/artifacts": () => jsonResponse({ rows: [], total: 0, offset: 0, limit: 250 }),
      "/tree": () => jsonResponse(TREE_PAYLOAD),
    });
    const { client } = queryWrapper();
    client.setQueryData(["run-tree", "run-1"], TREE_PAYLOAD);

    render(
      <QueryClientProvider client={client}>
        <SilentBoundary>
          <DataGrid />
          <ThrowInRender />
        </SilentBoundary>
      </QueryClientProvider>,
    );

    expect(screen.getByTestId("caught")).toBeTruthy();
    expect(familyForKind("custom-kind")).toBeUndefined();
  });

  it("records kindTypeCounts after commit so majority family columns resolve", async () => {
    installFetch({
      "/artifacts": () => jsonResponse({ rows: [], total: 0, offset: 0, limit: 250 }),
      "/tree": () => jsonResponse(TREE_PAYLOAD),
    });
    renderWithClient(<DataGrid />);

    await waitFor(() => expect(familyForKind("custom-kind")?.id).toBe("custom-fam"));
    expect(await screen.findByRole("columnheader", { name: /메시지/ })).toBeTruthy();
  });
});
