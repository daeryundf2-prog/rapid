import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { IMAGE_ZOOM_MAX, ImageStage, nextImageZoom } from "./ImageStage";

afterEach(cleanup);

function show(size: { width?: number; height?: number } = { width: 200, height: 100 }) {
  const outerKey = vi.fn();
  render(
    // biome-ignore lint/a11y/noStaticElementInteractions: stands in for the console's global key handler
    <div onKeyDown={outerKey}>
      <ImageStage {...size} label="fixture.png">
        <img alt="fixture" />
      </ImageStage>
    </div>,
  );
  const canvas = screen.getByTestId("image-stage").querySelector<HTMLElement>(".image-stage-canvas");
  if (!canvas) throw new Error("canvas missing");
  return { canvas, frame: screen.getByRole("region"), outerKey };
}

describe("image stage", () => {
  it("steps the zoom between fit and the upper bound", () => {
    expect(nextImageZoom(1, -1)).toBe(1);
    expect(nextImageZoom(1, 1)).toBe(1.25);
    expect(nextImageZoom(1.25, -1)).toBe(1);
    expect(nextImageZoom(IMAGE_ZOOM_MAX, 1)).toBe(IMAGE_ZOOM_MAX);
  });

  it("zooms with the buttons and returns to fit", () => {
    const { canvas } = show();
    expect(canvas.dataset.fit).toBe("on");
    expect((screen.getByRole("button", { name: "축소" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "확대" }));
    expect(screen.getByTestId("image-zoom").textContent).toBe("125%");
    expect(canvas.style.width).toBe("125%");
    expect(canvas.dataset.fit).toBeUndefined();
    fireEvent.click(screen.getByRole("button", { name: "화면에 맞춤" }));
    expect(screen.getByTestId("image-zoom").textContent).toBe("100%");
    expect(canvas.dataset.fit).toBe("on");
  });

  it("takes + and - only while the frame has focus and keeps them from the console's keys", () => {
    const { canvas, frame, outerKey } = show();
    fireEvent.keyDown(frame, { key: "+" });
    expect(canvas.style.width).toBe("125%");
    fireEvent.keyDown(frame, { key: "-" });
    expect(canvas.dataset.fit).toBe("on");
    expect(outerKey).not.toHaveBeenCalled();
    fireEvent.keyDown(frame, { key: "r" });
    fireEvent.keyDown(frame, { key: "+", ctrlKey: true });
    expect(outerKey).toHaveBeenCalledTimes(2);
    expect(canvas.dataset.fit).toBe("on");
  });

  it("turns in quarter steps, swapping the frame's sides when the size is known", () => {
    const { canvas } = show();
    fireEvent.click(screen.getByRole("button", { name: "90° 회전" }));
    expect(canvas.dataset.turns).toBe("1");
    expect(Number.parseFloat(canvas.style.aspectRatio)).toBe(0.5);
    expect(screen.getByTestId("image-turned").textContent).toContain("90°");
    for (let turn = 0; turn < 3; turn += 1) fireEvent.click(screen.getByRole("button", { name: "90° 회전" }));
    expect(canvas.dataset.turns).toBe("0");
    expect(screen.queryByTestId("image-turned")).toBeNull();
  });

  it("still shows a turned image whose size the server could not read", () => {
    const { canvas } = show({});
    fireEvent.click(screen.getByRole("button", { name: "90° 회전" }));
    const turn = canvas.querySelector<HTMLElement>(".image-stage-turn");
    expect(canvas.style.aspectRatio).toBe("");
    expect(turn?.style.position).toBe("");
    expect(turn?.style.transform).toBe("rotate(90deg)");
  });
});
