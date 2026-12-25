import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DisabledReason } from "./primitives";

function rect(left: number, top: number, width: number, height: number): DOMRect {
  return {
    x: left,
    y: top,
    left,
    top,
    right: left + width,
    bottom: top + height,
    width,
    height,
    toJSON: () => ({}),
  };
}

function mockRects(wrapper: HTMLElement, anchor: DOMRect, tooltip: DOMRect): void {
  const original = HTMLElement.prototype.getBoundingClientRect;
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (this: HTMLElement) {
    if (this.getAttribute("role") === "tooltip") return tooltip;
    return this === wrapper ? anchor : original.call(this);
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("DisabledReason tooltip viewport & overflow clamping", () => {
  it("portals out of overflow-clipped containers and wraps long reasons", () => {
    render(
      <div data-testid="clip-box" style={{ overflow: "hidden", width: 80 }}>
        <DisabledReason reason="이 작업은 완료된 처리 작업에서만 실행할 수 있습니다. 처리가 끝난 뒤 다시 시도하세요.">
          <button type="button">실행</button>
        </DisabledReason>
      </div>,
    );
    const btn = screen.getByRole("button", { name: "실행" });
    act(() => btn.focus());

    const tip = document.querySelector('[role="tooltip"]') as HTMLElement | null;
    expect(tip).not.toBeNull();
    expect(tip?.parentElement).toBe(document.body);
    expect(screen.getByTestId("clip-box").contains(tip)).toBe(false);
    expect(tip?.style.position).toBe("fixed");
    expect(tip?.style.whiteSpace).toBe("normal");
    expect(tip?.style.maxWidth).toContain("100vw");
  });

  it("clamps horizontally when anchored near the right edge of the viewport", () => {
    vi.spyOn(window, "innerWidth", "get").mockReturnValue(1024);
    vi.spyOn(window, "innerHeight", "get").mockReturnValue(768);

    const { container } = render(
      <DisabledReason reason="오른쪽 끝 버튼의 비활성 사유입니다">
        <button type="button">오른쪽 버튼</button>
      </DisabledReason>,
    );
    const wrapper = container.querySelector(".disabled-reason") as HTMLElement;
    mockRects(wrapper, rect(950, 40, 66, 28), rect(0, 0, 240, 32));

    const btn = screen.getByRole("button", { name: "오른쪽 버튼" });
    act(() => btn.focus());

    const tip = document.querySelector('[role="tooltip"]') as HTMLElement | null;
    expect(tip).not.toBeNull();
    const left = Number.parseFloat(tip?.style.left ?? "");
    expect(Number.isFinite(left)).toBe(true);
    expect(left).toBeGreaterThanOrEqual(8);
    expect(left + 240).toBeLessThanOrEqual(1024 - 8);
  });

  it("flips above the trigger when anchored near the bottom of the viewport", () => {
    vi.spyOn(window, "innerWidth", "get").mockReturnValue(1024);
    vi.spyOn(window, "innerHeight", "get").mockReturnValue(768);

    const { container } = render(
      <DisabledReason reason="아래쪽 끝 버튼의 비활성 사유입니다">
        <button type="button">아래 버튼</button>
      </DisabledReason>,
    );
    const wrapper = container.querySelector(".disabled-reason") as HTMLElement;
    mockRects(wrapper, rect(100, 730, 80, 28), rect(0, 0, 200, 40));

    const btn = screen.getByRole("button", { name: "아래 버튼" });
    act(() => btn.focus());

    const tip = document.querySelector('[role="tooltip"]') as HTMLElement | null;
    expect(tip).not.toBeNull();
    expect(tip?.style.top).toMatch(/px$/);
    const top = Number.parseFloat(tip?.style.top ?? "");
    expect(Number.isFinite(top)).toBe(true);
    expect(top).toBeGreaterThanOrEqual(8);
    expect(top + 40).toBeLessThanOrEqual(730 - 4);
    expect(top).toBe(730 - 4 - 40);
  });
});
