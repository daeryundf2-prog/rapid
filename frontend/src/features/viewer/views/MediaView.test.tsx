import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { installFetch, jsonResponse, preview } from "../testSupport";
import { MediaView, parseCueTime } from "./MediaView";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function showMedia() {
  const onOpenOriginal = vi.fn();
  const onCopy = vi.fn();
  const rendered = render(
    <MediaView
      runId="run-1"
      preview={preview({
        path: "C:/evidence/tone.wav",
        name: "tone.wav",
        mime_type: "audio/wav",
        preview_type: "media",
        media: {
          transcript_sidecars: [
            {
              name: "tone.srt",
              cues: [
                { start: "00:00:01,500", end: "00:00:02,500", text: "Valid fixture cue" },
                { start: "0x10", end: "00:00:23,000", text: "Invalid fixture cue" },
                { start: "00:00:10,000", end: "00:00:11,000", text: "Past EOF fixture cue" },
              ],
            },
          ],
        },
      })}
      onCopy={onCopy}
      onOpenOriginal={onOpenOriginal}
    />,
  );
  return { ...rendered, onOpenOriginal, onCopy };
}

describe("media evidence preview", () => {
  it("preserves real cue timing while refusing ambiguous clock values", () => {
    expect(parseCueTime("00:01:02.500")).toBe(62.5);
    expect(parseCueTime("01:02,5")).toBe(62.5);
    expect(parseCueTime("62.5")).toBe(62.5);
    for (const value of [" ", "0x10", "1e2", "-5", "1::02", "01:61", "1:2:3:4"]) {
      expect(parseCueTime(value)).toBeNull();
    }
  });

  it("shows audio first, keeps sidecar cues collapsed, and seeks without autoplay or clamping", async () => {
    URL.createObjectURL = vi.fn(() => "blob:audio-fixture");
    URL.revokeObjectURL = vi.fn();
    const play = vi.spyOn(HTMLMediaElement.prototype, "play").mockResolvedValue(undefined);
    const calls = installFetch({
      "source-file": () => new Response("wav", { headers: { "content-type": "audio/wav" } }),
      "source-media-cue": () => ({ copy_safe_citation: { text: "Synthetic cue citation" } }),
    });
    const { container, onCopy } = showMedia();
    const player = await screen.findByLabelText("tone.wav 재생");
    expect(player).toBeInstanceOf(HTMLAudioElement);
    const details = container.querySelector("details");
    expect(details?.open).toBe(false);
    const media = player as HTMLAudioElement;
    Object.defineProperty(media, "duration", { value: 5 });
    if (details) details.open = true;
    expect(screen.getByText(/전체 구간이 아닐 수 있으며/)).toBeTruthy();
    // Cues wait for the player's metadata (its length) before they seek.
    const valid = screen.getByRole("button", { name: /Valid fixture cue/ }) as HTMLButtonElement;
    expect(valid.disabled).toBe(true);
    fireEvent.loadedMetadata(media);
    expect(valid.disabled).toBe(false);
    fireEvent.click(valid);
    expect(media.currentTime).toBe(1.5);
    expect(play).not.toHaveBeenCalled();
    expect((screen.getByRole("button", { name: /Invalid fixture cue/ }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    fireEvent.click(screen.getByRole("button", { name: /Past EOF fixture cue/ }));
    expect(screen.getByRole("status").textContent).toContain("길이를 벗어납니다");
    expect(media.currentTime).toBe(1.5);
    fireEvent.click(screen.getByRole("button", { name: "00:00:10,000 구간 인용 복사" }));
    await waitFor(() => expect(onCopy).toHaveBeenCalledWith("Synthetic cue citation", expect.any(String)));
    const request = calls.find((call) => call.url.pathname.endsWith("/source-media-cue"));
    expect(request?.url.searchParams.get("sidecar_index")).toBe("1");
    expect(request?.url.searchParams.get("cue_index")).toBe("3");
  });

  it("offers original access if fetching the playable source fails", async () => {
    installFetch({ "source-file": () => jsonResponse({ detail: "fixture failure" }, 503) });
    const { onOpenOriginal } = showMedia();
    expect(await screen.findByText(/미디어를 불러오지 못했습니다/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "원본 열기" }));
    expect(onOpenOriginal).toHaveBeenCalledTimes(1);
  });
});
