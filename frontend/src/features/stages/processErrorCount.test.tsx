import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RunWithProgress } from "../../api/runsProgress";
import { resetCommandRegistry } from "../../commands/registry";
import { EMPTY_ROUTE, parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { useAnalysisStore } from "../analysis/store";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { ProcessPage } from "./ProcessStage";
import { resetStageMemory } from "./stages";

function renderProcessPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ProcessPage />
    </QueryClientProvider>,
  );
}

function openRun(run: Record<string, unknown>) {
  useAppStore.setState({
    route: { ...EMPTY_ROUTE, ...parseHash(`#/case/${String(run.run_id)}/process`) },
    runs: [{ request: { root: "C:/synthetic/folder", mode: "quick" }, ...run } as unknown as RunWithProgress],
  });
}

function installRunRoutes() {
  installFetch({
    "/plan": () => jsonResponse({ detail: "not found" }, 404),
    "/summary": () => jsonResponse({ steps: [], warnings: [] }),
    "/api/runs/": () => jsonResponse({ detail: "not found" }, 404),
  });
}

beforeEach(() => {
  resetCommandRegistry();
  resetStageMemory();
  useAnalysisStore.setState({ runId: null, analyses: [], available: true, dialog: null });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  resetCommandRegistry();
});

describe("ProcessPage error count", () => {
  it.each([
    ["finished", { run_id: "run-done", status: "completed" }],
    ["active without a count", { run_id: "run-live", status: "running" }],
  ])("states no error count for a run that is %s, instead of zero", (_label, run) => {
    installRunRoutes();
    openRun(run);
    renderProcessPage();
    expect(screen.getByTestId("process-run-status")).toBeTruthy();
    expect(screen.queryByTestId("process-run-errors")).toBeNull();
  });

  it("keeps the live list-row count for an active run", () => {
    installRunRoutes();
    openRun({ run_id: "run-live", status: "running", progress: { error_count: 0 } });
    renderProcessPage();
    expect(screen.getByTestId("process-run-errors").textContent).toBe("0");
  });
});
