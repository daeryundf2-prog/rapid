import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LiveRegion } from "../../a11y";
import { ErrorState } from "./ViewState";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

it("a failed read is spoken once, and again when it fails for another reason", () => {
  vi.useFakeTimers();
  const { rerender } = render(<ErrorState message="목록을 불러오지 못했습니다" />, {
    wrapper: ({ children }) => (
      <>
        <LiveRegion />
        {children}
      </>
    ),
  });
  const spoken = () => {
    act(() => vi.runAllTimers());
    return screen.getByTestId("live-assertive").textContent?.trim();
  };
  expect(spoken()).toBe("목록을 불러오지 못했습니다");
  expect(screen.getAllByRole("alert")).toHaveLength(1);
  rerender(<ErrorState message="서버에 연결할 수 없습니다" />);
  expect(spoken()).toBe("서버에 연결할 수 없습니다");
});
