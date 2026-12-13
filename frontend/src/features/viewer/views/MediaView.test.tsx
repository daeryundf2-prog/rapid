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

  it("forces application/octet-stream for dangerous MIME types (text/html, image/svg+xml) while keeping audio/video playback", async () => {
    const created: Blob[] = [];
    URL.createObjectURL = vi.fn((blob: Blob) => {
      created.push(blob);
      return `blob:media-${created.length}`;
    });
    URL.revokeObjectURL = vi.fn();

    // Dangerous HTML returned as media source -> must be neutralized to application/octet-stream.
    installFetch({
      "source-file": () => new Response("<html><script>alert(1)</script></html>", {
        headers: { "content-type": "text/html; charset=utf-8" },
      }),
    });
    showMedia();
    await screen.findByLabelText("tone.wav 재생");
    expect(created).toHaveLength(1);
    expect(created[0]?.type).toBe("application/octet-stream");
    cleanup();
    created.length = 0;

    // Dangerous SVG returned as video source and poster -> both neutralized to application/octet-stream.
    installFetch({
      "source-file": () => new Response("<svg/>", { headers: { "content-type": "image/svg+xml" } }),
      "source-thumbnail": () => new Response("<svg/>", { headers: { "content-type": "image/svg+xml" } }),
    });
    render(
      <MediaView
        runId="run-1"
        preview={preview({
          path: "C:/evidence/clip.mp4",
          name: "clip.mp4",
          mime_type: "video/mp4",
          preview_type: "media",
        })}
        onCopy={vi.fn()}
        onOpenOriginal={vi.fn()}
      />,
    );
    await screen.findByLabelText("clip.mp4 재생");
    await waitFor(() => expect(created.length).toBeGreaterThanOrEqual(2));
    expect(created.every((blob) => blob.type === "application/octet-stream")).toBe(true);
    cleanup();
    created.length = 0;

    // Normal video + raster poster keep their native video/mp4 and image/jpeg MIME types.
    installFetch({
      "source-file": () => new Response("mp4-bytes", { headers: { "content-type": "video/mp4" } }),
      "source-thumbnail": () => new Response("jpg-bytes", { headers: { "content-type": "image/jpeg" } }),
    });
    render(
      <MediaView
        runId="run-1"
        preview={preview({
          path: "C:/evidence/normal.mp4",
          name: "normal.mp4",
          mime_type: "video/mp4",
          preview_type: "media",
        })}
        onCopy={vi.fn()}
        onOpenOriginal={vi.fn()}
      />,
    );
    const video = await screen.findByLabelText("normal.mp4 재생");
    expect(video).toBeInstanceOf(HTMLVideoElement);
    await waitFor(() => expect(created).toHaveLength(2));
    expect(created.map((blob) => blob.type).sort()).toEqual(["image/jpeg", "video/mp4"]);
  });
});
