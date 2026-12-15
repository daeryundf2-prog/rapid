import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DisabledReason } from "./primitives";

function mockRect(el: Element, rect: Partial<DOMRect>): void {
  const full = {
    x: rect.left ?? 0,
    y: rect.top ?? 0,
    left: rect.left ?? 0,
    top: rect.top ?? 0,
    right: rect.right ?? (rect.left ?? 0) + (rect.width ?? 0),
    bottom: rect.bottom ?? (rect.top ?? 0) + (rect.height ?? 0),
    width: rect.width ?? 0,
    height: rect.height ?? 0,
    toJSON: () => ({}),
  } as DOMRect;
  vi.spyOn(el, "getBoundingClientRect").mockReturnValue(full);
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
    mockRect(wrapper, { left: 950, right: 1016, top: 40, bottom: 68, width: 66, height: 28 });

    const origRect = HTMLElement.prototype.getBoundingClientRect;
    vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute("role") === "tooltip") {
        return {
          x: 0,
          y: 0,
          left: 0,
          top: 0,
          right: 240,
          bottom: 32,
          width: 240,
          height: 32,
          toJSON: () => ({}),
        } as DOMRect;
      }
      if (this === wrapper) {
        return {
          x: 950,
          y: 40,
          left: 950,
          top: 40,
          right: 1016,
          bottom: 68,
          width: 66,
          height: 28,
          toJSON: () => ({}),
        } as DOMRect;
      }
      return origRect.call(this);
    });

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

    const origRect = HTMLElement.prototype.getBoundingClientRect;
    vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute("role") === "tooltip") {
        return {
          x: 0,
          y: 0,
          left: 0,
          top: 0,
          right: 200,
          bottom: 40,
          width: 200,
          height: 40,
          toJSON: () => ({}),
        } as DOMRect;
      }
      if (this === wrapper) {
        return {
          x: 100,
          y: 730,
          left: 100,
          top: 730,
          right: 180,
          bottom: 758,
          width: 80,
          height: 28,
          toJSON: () => ({}),
        } as DOMRect;
      }
      return origRect.call(this);
    });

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
