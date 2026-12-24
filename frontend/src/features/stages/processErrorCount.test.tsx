import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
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

function routeDetail(detail: (path: string) => Response) {
  installFetch({
    "/plan": () => jsonResponse({ detail: "not found" }, 404),
    "/summary": () => jsonResponse({ steps: [], warnings: [] }),
    "/api/runs/": (url) => detail(url.pathname),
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
  it("reads a finished run's error count from the run detail, not the progress-less list row", async () => {
    routeDetail((path) =>
      path === "/api/runs/run-failed"
        ? jsonResponse({ run_id: "run-failed", status: "failed", progress: { error_count: 3 } })
        : jsonResponse({ detail: "not found" }, 404),
    );
    openRun({ run_id: "run-failed", status: "failed" });
    renderProcessPage();
    await waitFor(() => expect(screen.getByTestId("process-run-errors").textContent).toBe("3"));
  });

  it("shows an unknown count as a dash instead of zero", async () => {
    routeDetail(() => jsonResponse({ detail: "not found" }, 404));
    openRun({ run_id: "run-done", status: "completed" });
    renderProcessPage();
    expect(screen.getByTestId("process-run-errors").textContent).toBe("—");
    await waitFor(() => expect(screen.getByTestId("process-run-errors").textContent).toBe("—"));
  });

  it("keeps the live list-row count for an active run", () => {
    routeDetail(() => jsonResponse({ detail: "not found" }, 404));
    openRun({ run_id: "run-live", status: "running", progress: { error_count: 0 } });
    renderProcessPage();
    expect(screen.getByTestId("process-run-errors").textContent).toBe("0");
  });
});
