import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type * as A11y from "../a11y";
import type { RunWithProgress } from "../api/runsProgress";
import { resetCommandRegistry } from "../commands/registry";
import { resetAppStore, useAppStore } from "../state/store";
import { StatusBar } from "./StatusBar";

const announceMock = vi.hoisted(() => vi.fn());
vi.mock("../a11y", async (importOriginal) => ({
  ...(await importOriginal<typeof A11y>()),
  announce: announceMock,
}));

const runs = [
  { run_id: "run-a", status: "running", request: { root: "D:/ev/a.E01" }, progress: { stage: "artifacts" } },
  { run_id: "run-b", status: "completed", request: { root: "D:/ev/b.E01" } },
] as unknown as RunWithProgress[];

beforeEach(() => {
  resetCommandRegistry();
  announceMock.mockClear();
  resetAppStore({ route: { runId: "run-a", collection: "process" } });
  useAppStore.getState().setRuns(runs);
});

afterEach(() => {
  cleanup();
  resetCommandRegistry();
});

describe("status bar run announcements", () => {
  it("stays quiet when the examiner switches cases and still announces the open run's next stage", () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <StatusBar />
      </QueryClientProvider>,
    );
    act(() => useAppStore.getState().navigate({ runId: "run-b", collection: "process" }));
    act(() => useAppStore.getState().navigate({ runId: "run-a", collection: "process" }));
    expect(announceMock).not.toHaveBeenCalled();

    const next = [{ ...runs[0], progress: { stage: "timeline" } }, runs[1]] as RunWithProgress[];
    act(() => useAppStore.getState().setRuns(next));
    expect(announceMock).toHaveBeenCalledTimes(1);
    expect(announceMock.mock.calls[0]?.[0]).toContain("timeline");
  });
});
