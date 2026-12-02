import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { announce, LiveRegion } from "../a11y";
import { resetAnnouncer } from "../a11y/announcer";
import { BUTTON_CONFIRMATION_MS } from "../tokens/motion";
import { CommandButton } from "./CommandButton";
import { registerCommand, resetCommandRegistry } from "./registry";

function deferred() {
  let finish!: () => void;
  let fail!: (error: Error) => void;
  const promise = new Promise<void>((resolve, reject) => {
    finish = resolve;
    fail = reject;
  });
  return { promise, finish, fail };
}

describe("command button feedback", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => {
    cleanup();
    resetCommandRegistry();
    resetAnnouncer();
    vi.useRealTimers();
  });

  it.each([true, false])("keeps the button name and reports the result (success=%s)", async (ok) => {
    const first = deferred();
    const retry = deferred();
    const run = vi
      .fn()
      .mockImplementationOnce(async () => {
        await first.promise;
        announce("저장했습니다");
      })
      .mockImplementationOnce(() => retry.promise);
    registerCommand({ id: "test.save", group: "case", label: "저장", run });
    render(
      <>
        <LiveRegion />
        <CommandButton command="test.save" />
      </>,
    );
    const button = screen.getByRole("button", { name: "저장" });
    button.focus();
    // Both events arrive before React can render aria-disabled.
    act(() => {
      button.click();
      button.click();
    });
    expect(run).toHaveBeenCalledTimes(1);
    expect(button.getAttribute("aria-busy")).toBe("true");
    expect(button.getAttribute("aria-disabled")).toBe("true");
    expect(button.getAttribute("data-feedback")).toBe("pending");
    expect(button.querySelector("[data-icon=clock]")).toBeTruthy();
    expect(document.activeElement).toBe(button);
    await act(() => vi.advanceTimersByTimeAsync(1));
    await act(async () => {
      if (ok) first.finish();
      else first.fail(new Error("저장 오류"));
    });
    expect(button.getAttribute("data-feedback")).toBe(ok ? "success" : "failure");
    expect(button.querySelector(ok ? "[data-icon=check]" : "[data-icon=error]")).toBeTruthy();
    expect(button.hasAttribute("aria-busy")).toBe(false);
    expect(button.hasAttribute("aria-disabled")).toBe(false);
    expect(screen.getByRole("button", { name: "저장" })).toBe(button);
    await act(() => vi.advanceTimersByTimeAsync(150));
    expect(screen.getByRole(ok ? "status" : "alert").textContent).toContain(
      ok ? "저장했습니다" : "저장 오류",
    );

    fireEvent.click(button);
    expect(run).toHaveBeenCalledTimes(2);
    await act(() => vi.advanceTimersByTimeAsync(1200));
    expect(button.getAttribute("data-feedback")).toBe("pending");
    await act(async () => retry.finish());
    expect(button.getAttribute("data-feedback")).toBe("success");
    expect(BUTTON_CONFIRMATION_MS).toBeLessThanOrEqual(1200);
    await act(() => vi.advanceTimersByTimeAsync(BUTTON_CONFIRMATION_MS));
    expect(button.hasAttribute("data-feedback")).toBe(false);
  });

  it("keeps a synchronous dialog opener free of a completion mark", async () => {
    registerCommand({ id: "test.open", group: "case", label: "열기", run: vi.fn() });
    render(<CommandButton command="test.open" />);
    const button = screen.getByRole("button", { name: "열기" });
    await act(async () => button.click());
    expect(button.hasAttribute("data-feedback")).toBe(false);
  });

  it("does not carry an earlier action's state over to a new icon-only command", async () => {
    const first = deferred();
    const second = deferred();
    registerCommand({
      id: "test.first",
      group: "case",
      label: "첫 작업",
      icon: "play",
      run: () => first.promise,
    });
    registerCommand({
      id: "test.second",
      group: "case",
      label: "다음 작업",
      icon: "play",
      run: () => second.promise,
    });
    const view = render(<CommandButton command="test.first" iconOnly />);
    fireEvent.click(screen.getByRole("button", { name: "첫 작업" }));
    view.rerender(<CommandButton command="test.second" iconOnly />);
    const button = screen.getByRole("button", { name: "다음 작업" });
    expect(button.hasAttribute("aria-busy")).toBe(false);
    fireEvent.click(button);
    await act(() => vi.advanceTimersByTimeAsync(1));
    await act(async () => first.finish());
    expect(button.getAttribute("data-feedback")).toBe("pending");
    await act(async () => second.finish());
    expect(button.getAttribute("data-feedback")).toBe("success");
    expect(button.querySelectorAll("svg")).toHaveLength(1);
  });

  it("leaves a handled export failure to its existing announcement", async () => {
    const request = deferred();
    registerCommand({
      id: "export.case-report",
      group: "export",
      label: "내보내기",
      run: () => request.promise.catch(() => announce("저장하지 못했습니다", { politeness: "assertive" })),
    });
    render(
      <>
        <LiveRegion />
        <CommandButton command="export.case-report" />
      </>,
    );
    const button = screen.getByRole("button", { name: "내보내기" });
    fireEvent.click(button);
    await act(() => vi.advanceTimersByTimeAsync(1));
    await act(async () => request.fail(new Error()));
    await act(() => vi.advanceTimersByTimeAsync(50));
    expect(button.hasAttribute("data-feedback")).toBe(false);
    expect(screen.getByRole("alert").textContent).toContain("저장하지 못했습니다");
  });
});
