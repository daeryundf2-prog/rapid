import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { shownRunStatus } from "../api/runs";
import { mockFetch, renderWithQuery } from "../features/case/testUtils";
import { RunFailureNote, RunIssues } from "./RunFailure";
import { supportFileContent } from "./SupportFile";
import { useToastStore } from "./toastStore";

const failed = {
  run_id: "run-9",
  error: "[Errno 28] No space left on device",
  failure: { code: "disk_full", cause: "남은 공간이 부족합니다.", action: "공간을 비우세요." },
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  useToastStore.getState().clear();
});

describe("a run's failure", () => {
  it("leads with the Korean cause and action; the code and the raw text stay folded", () => {
    mockFetch({});
    renderWithQuery(<RunFailureNote run={failed} />);
    const cause = screen.getByText(failed.failure.cause);
    expect(cause.closest("details")).toBeNull();
    expect(cause.nextElementSibling?.textContent).toBe(failed.failure.action);
    expect(screen.getByText("disk_full").closest("details")?.open).toBe(false);
    expect(screen.getByText(/No space left/).closest("details")?.open).toBe(false);
  });

  it("downloads the support file of that run and says what is in it", async () => {
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    const { calls } = mockFetch({
      "GET /api/support-bundle": new Response("x", {
        headers: { "content-disposition": 'attachment; filename="support.zip"' },
      }),
    });
    renderWithQuery(<RunFailureNote run={failed} />);
    const button = screen.getByTestId("support-file");
    const described = document.getElementById(button.getAttribute("aria-describedby") as string);
    expect(described?.textContent).toBe(supportFileContent(true));
    fireEvent.click(button);
    await waitFor(() => expect(useToastStore.getState().toasts[0]?.text).toContain("support.zip"));
    expect(calls[0]?.url).toBe("/api/support-bundle?run_id=run-9");
  });

  it("shows resume instructions in the interrupted row without hovering", () => {
    const failure = {
      code: "interrupted",
      cause: "처리 작업이 중단되었습니다.",
      action: "‘이어서 실행’을 누르면 남은 단계부터 처리합니다.",
    };
    const { rerender } = render(<RunIssues run={{ run_id: "run-1", failure }} name="합성" />);
    expect(screen.getByText(failure.cause)).toBeTruthy();
    expect(screen.getByText(failure.action)).toBeTruthy();
    rerender(<RunIssues run={failed} name="합성" />);
    expect(screen.queryByText(failure.action)).toBeNull();
    expect(screen.queryByText(failed.failure.action)).toBeNull();
  });

  it("marks a run in a list with its error and warning count, linked to the processing page", () => {
    render(<RunIssues run={{ run_id: "run-9", problem_counts: { error: 2, warning: 1400 } }} name="합성" />);
    const link = screen.getByRole("link", { name: "합성 처리 문제 오류 2 · 경고 1,400, 처리 화면에서 보기" });
    expect(link.getAttribute("href")).toBe("#/case/run-9/process");
    cleanup();
    const { container } = render(
      <RunIssues run={{ run_id: "run-9", problem_counts: { error: 0, warning: 0 } }} name="합성" />,
    );
    expect(container.childElementCount).toBe(0);
  });

  it("shows a completed run with unfinished steps as partial", () => {
    expect(shownRunStatus({ status: "completed", plan_outcome: "partial" })).toBe("partial");
    expect(shownRunStatus({ status: "completed", plan_outcome: "complete" })).toBe("completed");
    expect(shownRunStatus({ status: "running", plan_outcome: "partial" })).toBe("running");
    expect(shownRunStatus({ status: "completed", plan_outcome: "interrupted" })).toBe("partial");
    expect(shownRunStatus({ status: "completed", plan_outcome: "cancelled" })).toBe("cancelled");
    expect(shownRunStatus({ status: "completed" })).toBe("completed");
    for (const outcome of ["rerun-stopped", "rerun-running", "state-unknown"])
      expect(shownRunStatus({ status: "completed", plan_outcome: outcome })).toBe(outcome);
  });
});
