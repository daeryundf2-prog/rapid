import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import * as cases from "../api/cases";
import { useAppStore } from "../state/store";
import { MergedResultNotice } from "./MergedResultNotice";

const initial = useAppStore.getState();

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  useAppStore.setState(initial, true);
});

function open(status: string, messages: string[]) {
  const asked = vi.spyOn(cases, "getRunProblems").mockResolvedValue({
    groups: messages.map((message) => ({ items: [{ message }] })),
  } as unknown as cases.RunProblems);
  useAppStore.setState({
    route: { ...initial.route, runId: "r1" },
    runs: [{ run_id: "r1", status }],
  } as unknown as Partial<ReturnType<typeof useAppStore.getState>>);
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MergedResultNotice />
    </QueryClientProvider>,
  );
  return asked;
}

it("an opened result that an earlier version merged says so", async () => {
  open("completed", ["처음부터 다시 처리하세요."]);
  expect((await screen.findByTestId("merged-result-notice")).textContent).toBe("처음부터 다시 처리하세요.");
});

it("another result shows nothing", async () => {
  const asked = open("completed", []);
  await vi.waitFor(() => expect(asked).toHaveBeenCalledWith("r1", { reasonId: "merged-result", limit: 1 }));
  expect(screen.queryByTestId("merged-result-notice")).toBeNull();
});

it("a run that has not ended is not asked about", () => {
  expect(open("running", ["x"])).not.toHaveBeenCalled();
});
