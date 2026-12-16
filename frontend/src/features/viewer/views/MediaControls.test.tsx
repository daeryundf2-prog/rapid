import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { KeyboardEvent } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FRAME_STEP_SECONDS, MediaControls, mediaKey, steppedRate } from "./MediaControls";

afterEach(cleanup);

function player(currentTime: number, duration = 100) {
  return { currentTime, duration, playbackRate: 1, pause: vi.fn() } as unknown as HTMLMediaElement;
}

function key(name: string, extra: Partial<KeyboardEvent<HTMLElement>> = {}) {
  return {
    key: name,
    preventDefault: vi.fn(),
    stopPropagation: vi.fn(),
    ...extra,
  } as KeyboardEvent<HTMLElement>;
}

describe("media review controls", () => {
  it("steps the speed along the listed rates and stops at both ends", () => {
    expect(steppedRate(1, 1)).toBe(1.25);
    expect(steppedRate(1, -1)).toBe(0.75);
    expect(steppedRate(4, 1)).toBe(4);
    expect(steppedRate(0.25, -1)).toBe(0.25);
    expect(steppedRate(3, 1)).toBe(1.25);
  });

  it("moves 5 seconds and one frame without leaving the media's length", () => {
    const media = player(2);
    const onRate = vi.fn();
    render(
      <MediaControls playerRef={{ current: media }} isVideo rate={1} onRate={onRate} disabled={false} />,
    );
    fireEvent.click(screen.getByRole("button", { name: "−5초" }));
    expect(media.currentTime).toBe(0);
    fireEvent.click(screen.getByRole("button", { name: "+5초" }));
    expect(media.currentTime).toBe(5);
    fireEvent.click(screen.getByRole("button", { name: "다음 프레임" }));
    expect(media.currentTime).toBeCloseTo(5 + FRAME_STEP_SECONDS);
    expect(media.pause).toHaveBeenCalledTimes(1);
    media.currentTime = 99;
    fireEvent.click(screen.getByRole("button", { name: "+5초" }));
    expect(media.currentTime).toBe(100);
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "2" } });
    expect(onRate).toHaveBeenCalledWith(2);
  });

  it("offers no frame steps for audio", () => {
    render(
      <MediaControls playerRef={{ current: player(0) }} isVideo={false} rate={1} onRate={vi.fn()} disabled />,
    );
    expect(screen.queryByRole("button", { name: "다음 프레임" })).toBeNull();
    expect((screen.getByRole("button", { name: "+5초" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("handles [ ] , . itself and leaves every other key to the console", () => {
    const media = player(10);
    const onRate = vi.fn();
    const slower = key("[");
    mediaKey(slower, media, 1, onRate, true);
    expect(onRate).toHaveBeenCalledWith(0.75);
    expect(slower.stopPropagation).toHaveBeenCalled();
    mediaKey(key("."), media, 1, onRate, true);
    expect(media.currentTime).toBeCloseTo(10 + FRAME_STEP_SECONDS);
    const audioFrame = key(".");
    mediaKey(audioFrame, media, 1, onRate, false);
    expect(audioFrame.stopPropagation).not.toHaveBeenCalled();
    const verdict = key("r");
    mediaKey(verdict, media, 1, onRate, true);
    expect(verdict.stopPropagation).not.toHaveBeenCalled();
    const modified = key("]", { ctrlKey: true });
    mediaKey(modified, media, 1, onRate, true);
    expect(onRate).toHaveBeenCalledTimes(1);
  });
});
