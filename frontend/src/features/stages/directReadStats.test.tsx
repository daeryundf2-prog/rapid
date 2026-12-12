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

beforeEach(() => {
  resetCommandRegistry();
  resetStageMemory();
  installFetch({
    "/plan": () => jsonResponse({ detail: "not found" }, 404),
    "/summary": () => jsonResponse({ steps: [], warnings: [] }),
  });
  useAnalysisStore.setState({ runId: null, analyses: [], available: true, dialog: null });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  resetCommandRegistry();
});

describe("ProcessPage direct-read (lazy tree) stats", () => {
  it("shows direct-read mode and bytes read when direct_read stats exist", () => {
    useAppStore.setState({
      route: { ...EMPTY_ROUTE, ...parseHash("#/case/run-lazy/process") },
      runs: [
        {
          run_id: "run-lazy",
          status: "completed",
          request: { root: "C:/synthetic/disk.E01", mode: "quick" },
          direct_read: {
            placeholders: 1234,
            files_read: 56,
            bytes_read: 12_582_912,
            read_errors: 2,
            short_reads: 0,
          },
        } as unknown as RunWithProgress,
      ],
    });

    renderProcessPage();

    expect(screen.getByTestId("process-direct-read").textContent).toBe("직접 읽기 (꺼내지 않음)");
    const bytesText = screen.getByTestId("process-direct-read-bytes").textContent ?? "";
    expect(bytesText).toContain("12.0 MB");
    expect(bytesText).toContain("56");
    expect(bytesText).toContain("1,234");
    expect(bytesText).toContain("읽기 오류 2건");
  });

  it("renders nothing extra when direct_read stats are absent", () => {
    useAppStore.setState({
      route: { ...EMPTY_ROUTE, ...parseHash("#/case/run-plain/process") },
      runs: [
        {
          run_id: "run-plain",
          status: "completed",
          request: { root: "C:/synthetic/folder", mode: "quick" },
        } as unknown as RunWithProgress,
      ],
    });

    renderProcessPage();

    expect(screen.queryByTestId("process-direct-read")).toBeNull();
    expect(screen.queryByTestId("process-direct-read-bytes")).toBeNull();
    expect(screen.queryByText(/직접 읽기/)).toBeNull();
  });
});
