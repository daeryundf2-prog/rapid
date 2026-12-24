import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CommitInput } from "./CommitInput";

function TrimmingParent() {
  const [path, setPath] = useState("");
  return (
    <>
      <CommitInput label="경로 포함" value={path} onCommit={(value) => setPath(value.trim())} />
      <button type="button" onClick={() => setPath("")}>
        지우기
      </button>
      <output data-testid="committed">{path}</output>
    </>
  );
}

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("CommitInput", () => {
  it("keeps a trailing space typed before a debounce commit that the parent trims", () => {
    render(<TrimmingParent />);
    const input = screen.getByRole("textbox", { name: "경로 포함" }) as HTMLInputElement;
    fireEvent.change(input, { target: { value: "Program " } });
    act(() => {
      vi.advanceTimersByTime(300);
    });
    expect(screen.getByTestId("committed").textContent).toBe("Program");
    expect(input.value).toBe("Program ");
    fireEvent.change(input, { target: { value: "Program Files" } });
    act(() => {
      vi.advanceTimersByTime(300);
    });
    expect(input.value).toBe("Program Files");
    expect(screen.getByTestId("committed").textContent).toBe("Program Files");
  });

  it("still follows an external reset after a trimmed commit", () => {
    render(<TrimmingParent />);
    const input = screen.getByRole("textbox", { name: "경로 포함" }) as HTMLInputElement;
    fireEvent.change(input, { target: { value: "Windows " } });
    act(() => {
      vi.advanceTimersByTime(300);
    });
    fireEvent.click(screen.getByRole("button", { name: "지우기" }));
    expect(input.value).toBe("");
  });
});
