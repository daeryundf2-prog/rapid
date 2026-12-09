import { cleanup, render, screen } from "@testing-library/react";
import { useRef } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Popover } from "./Popover";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function Host() {
  const trigger = useRef<HTMLButtonElement>(null);
  return (
    <div data-testid="pane" style={{ overflowX: "hidden" }}>
      <button ref={trigger} type="button">
        열기
      </button>
      <Popover id="p" open onClose={() => {}} triggerRef={trigger} label="조건">
        <button type="button">안</button>
      </Popover>
    </div>
  );
}

function layout(paneRight: number, left: number, width: number) {
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
    const pane = this.getAttribute("data-testid") === "pane";
    const box = pane ? { left: 0, right: paneRight } : { left, right: left + width };
    return {
      ...box,
      top: 0,
      bottom: 10,
      width: box.right - box.left,
      height: 10,
      x: box.left,
      y: 0,
    } as DOMRect;
  });
}

describe("Popover", () => {
  it("pulls a panel that would pass the clipping pane's right edge back inside it", () => {
    layout(1000, 900, 340);
    render(<Host />);
    expect(screen.getByRole("dialog", { name: "조건" }).style.marginInlineStart).toBe("-248px");
  });

  it("leaves a panel that fits where its anchor puts it", () => {
    layout(1000, 300, 340);
    render(<Host />);
    expect(screen.getByRole("dialog", { name: "조건" }).style.marginInlineStart).toBe("");
  });
});
