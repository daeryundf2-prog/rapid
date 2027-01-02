import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearAuthToken, setAuthToken } from "../../../api/client";
import type { Transcript } from "../../../api/viewer";
import { installFetch, jsonResponse, preview } from "../testSupport";
import { MediaView } from "./MediaView";

const PATH = "C:/사건/녹음 #1.wav";
const NOTE = "기계가 받아 적은 글, 사람이 들어 확인해야 함";
const transcript: Transcript = {
  machine_generated: true,
  note: NOTE,
  source_damaged: false,
  source_sha256: "a".repeat(64),
  engine: "tinyasr",
  engine_version: "10",
  language: "ko",
  model: "ko-model",
  model_sha256: "b".repeat(64),
  vad_sha256: "c".repeat(64),
  generated_at: "2026-12-31T23:03:00+00:00",
  segments: [
    { start: 1.25, end: 3.5, text: "녹음 내용을 확인합니다", low_confidence: true },
    { start: 4, end: 5, text: "다른 내용입니다", low_confidence: false },
    { start: 6, end: 9, text: "", low_confidence: null },
  ],
};

const audio = () => new Response("audio fixture", { headers: { "content-type": "audio/wav" } });

function showMedia(path = PATH) {
  return render(
    <MediaView
      runId="run-1"
      preview={preview({ path, name: "녹음.wav", mime_type: "audio/wav", preview_type: "media" })}
      onCopy={vi.fn()}
      onOpenOriginal={vi.fn()}
    />,
  );
}

async function readyAudio() {
  const player = (await screen.findByLabelText("녹음.wav 재생")) as HTMLAudioElement;
  Object.defineProperty(player, "duration", { value: 100 });
  fireEvent.loadedMetadata(player);
  return player;
}

beforeEach(() => {
  vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:transcript-test");
});

afterEach(() => {
  cleanup();
  clearAuthToken();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("local media transcription", () => {
  it("downloads the model only on demand, sends no media in the transcription request, and saves the authenticated server report", async () => {
    const createUrl = vi.mocked(URL.createObjectURL);
    setAuthToken("fixture-token");
    const report = `${NOTE}\n[00:00:01.250] 녹음 내용을 확인합니다`;
    const save = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const calls = installFetch({
      "source-file": audio,
      "source-transcript": (_url, init) =>
        init?.method === "POST" ? transcript : { tinyasr: "model-missing", transcript: null },
      "source-transcript-model": () => ({ tinyasr: "ready" }),
      "source-transcript-report": () =>
        new Response(report, {
          headers: {
            "content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent("서버 보고서.txt")}`,
          },
        }),
    });
    showMedia();
    await readyAudio();
    expect(calls.some((call) => call.url.pathname.includes("transcript"))).toBe(false);
    fireEvent.click(screen.getByText("받아쓰기"));
    const install = await screen.findByRole("button", { name: "한국어 모델 받기" });
    expect(screen.getByText(NOTE)).toBeTruthy();
    const status = calls.find((call) => call.url.pathname.endsWith("/source-transcript"));
    expect(status?.url.searchParams.get("path")).toBe(PATH);
    expect(calls.some((call) => call.init?.method === "POST")).toBe(false);
    fireEvent.click(install);
    expect(screen.getByText("한국어 모델을 내려받는 중…")).toBeTruthy();
    expect((install as HTMLButtonElement).disabled).toBe(true);
    const model = calls.find((call) => call.url.pathname.endsWith("/source-transcript-model"));
    expect(model?.init?.method).toBe("POST");
    expect(await screen.findByText("TinyASR 한국어 모델로 받아씁니다.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "받아쓰기 시작" }));
    expect(await screen.findByText(transcript.generated_at)).toBeTruthy();
    expect(screen.getByText(NOTE)).toBeTruthy();
    const generation = calls.find(
      (call) => call.url.pathname.endsWith("/source-transcript") && call.init?.method === "POST",
    );
    expect(generation?.url.searchParams.get("path")).toBe(PATH);
    expect(generation?.url.searchParams.get("language")).toBe("ko");
    expect(generation?.init?.body).toBeUndefined();
    expect(screen.getByText(/말소리가 있지만 적지 못함/)).toBeTruthy();
    expect(screen.getByText(transcript.source_sha256)).toBeTruthy();
    expect(screen.getByText("c".repeat(64))).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "받아쓰기 보고서 받기" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.contexts[0]).toHaveProperty("download", "서버 보고서.txt");
    const downloaded = createUrl.mock.lastCall?.[0];
    expect(downloaded instanceof Blob && (await downloaded.text())).toBe(report);
    const request = calls.find((call) => call.url.pathname.endsWith("/source-transcript-report"));
    expect(request?.url.searchParams.get("path")).toBe(PATH);
    expect(new Headers(request?.init?.headers).get("X-RapidTriage-Token")).toBe("fixture-token");
  });

  it("shows the local Whisper fallback, preserves an actionable error, and distinguishes no speech from search", async () => {
    let attempts = 0;
    const calls = installFetch({
      "source-file": audio,
      "source-transcript": (_url, init) => {
        if (init?.method !== "POST") return { tinyasr: "runtime-missing", transcript: null };
        if (++attempts === 1) return jsonResponse({ detail: "로컬 Whisper small 모델이 없습니다." }, 503);
        return { ...transcript, engine: "whisper", vad_sha256: null, segments: [] };
      },
    });
    showMedia();
    fireEvent.click(screen.getByText("받아쓰기"));
    expect(await screen.findByText(/대신 이 컴퓨터에 설치된 Whisper/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "한국어 모델 받기" })).toBeNull();
    fireEvent.change(screen.getByRole("combobox", { name: "언어" }), { target: { value: "auto" } });
    expect(screen.getByText(/언어 자동 감지는 이 컴퓨터에 설치된 Whisper/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "받아쓰기 시작" }));
    expect(await screen.findByText(/받아쓰기 실패: 로컬 Whisper small 모델이 없습니다/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "받아쓰기 시작" }));
    expect(await screen.findByText(/감지된 말소리가 없습니다/)).toBeTruthy();
    expect(screen.getByText(/Whisper 10/)).toBeTruthy();
    expect(screen.queryByText(/검색 결과가 없습니다/)).toBeNull();
    expect(calls.filter((call) => call.init?.method === "POST").map((call) => call.url.search)).toEqual([
      `?${new URLSearchParams({ path: PATH, language: "auto" })}`,
      `?${new URLSearchParams({ path: PATH, language: "auto" })}`,
    ]);
  });

  it("bounds visible segments, finds a Korean cue off-page by keyboard, and seeks without playing", async () => {
    const play = vi.spyOn(HTMLMediaElement.prototype, "play").mockResolvedValue(undefined);
    installFetch({
      "source-file": audio,
      "source-transcript": () => ({
        tinyasr: "ready",
        transcript: {
          ...transcript,
          segments: [
            ...Array.from({ length: 70 }, (_, index) => ({
              start: index / 100,
              end: 1,
              text: `앞 구간 ${index}`,
              low_confidence: false,
            })),
            ...transcript.segments,
          ],
        },
      }),
    });
    showMedia();
    const player = await readyAudio();
    fireEvent.click(screen.getByText("받아쓰기"));
    const box = await screen.findByRole("searchbox", { name: "받아쓰기 검색" });
    const cues = screen.getByRole("list", { name: "받아쓰기 구간" });
    expect(within(cues).getAllByRole("listitem")).toHaveLength(30);
    fireEvent.click(screen.getByRole("button", { name: "다음 구간" }));
    expect(screen.getByText(/31~60/)).toBeTruthy();
    box.focus();
    expect(fireEvent.keyDown(box, { key: "]" })).toBe(true);
    expect(player.playbackRate).toBe(1);
    fireEvent.change(box, { target: { value: "녹음".normalize("NFD") } });
    const cue = screen.getByRole("button", { name: /00:00:01\.250–00:00:03\.500 녹음 내용.*신뢰도 낮음/ });
    fireEvent.keyDown(box, { key: "Enter", isComposing: true });
    expect(document.activeElement).toBe(box);
    fireEvent.keyDown(box, { key: "Enter" });
    expect(document.activeElement).toBe(cue);
    fireEvent.click(cue);
    expect(player.currentTime).toBe(1.25);
    expect(play).not.toHaveBeenCalled();
    fireEvent.change(box, { target: { value: "없는 구간" } });
    expect(screen.getByText("검색 결과가 없습니다.")).toBeTruthy();
    expect(screen.queryByText(/감지된 말소리가 없습니다/)).toBeNull();
  });

  it("picks up a job that is already running for this file, stops it, and waits for one of another file", async () => {
    vi.spyOn(window, "setInterval").mockImplementation(((run: () => void) =>
      window.setTimeout(run, 20)) as never);
    let running: unknown = { here: true, seconds: 750.4 };
    const calls = installFetch({
      "source-file": audio,
      "source-transcript": () => ({ tinyasr: "ready", ffmpeg: true, running, transcript: null }),
      "source-transcript-cancel": () => ({ stopping: true }),
    });
    showMedia();
    fireEvent.click(screen.getByText("받아쓰기"));
    expect(await screen.findByText(/00:12:30까지 적었습니다/)).toBeTruthy();
    const start = screen.getByRole("button", { name: "받아쓰기 시작" }) as HTMLButtonElement;
    expect(start.disabled).toBe(true);
    running = { here: false, seconds: 0 };
    fireEvent.click(screen.getByRole("button", { name: "받아쓰기 멈추기" }));
    expect(calls.some((call) => call.url.pathname.endsWith("/source-transcript-cancel"))).toBe(true);
    expect(await screen.findByText(/다른 녹음을 받아쓰는 중입니다/)).toBeTruthy();
    expect(start.disabled).toBe(true);
  });

  it("keeps the job of a request that broke off and shows its result", async () => {
    vi.spyOn(window, "setInterval").mockImplementation(((run: () => void) =>
      window.setTimeout(run, 20)) as never);
    let asked = 0;
    installFetch({
      "source-file": audio,
      "source-transcript": (_url, init) => {
        if (init?.method === "POST") throw new TypeError("Failed to fetch");
        asked += 1;
        if (asked === 1) return { tinyasr: "ready", ffmpeg: true, running: null, transcript: null };
        if (asked === 2)
          return { tinyasr: "ready", ffmpeg: true, running: { here: true, seconds: 5 }, transcript: null };
        return { tinyasr: "ready", ffmpeg: true, running: null, transcript };
      },
    });
    showMedia();
    fireEvent.click(screen.getByText("받아쓰기"));
    fireEvent.click(await screen.findByRole("button", { name: "받아쓰기 시작" }));
    expect(await screen.findByText(transcript.generated_at)).toBeTruthy();
    expect(screen.queryByText(/받아쓰기 실패/)).toBeNull();
  });

  it("does not start without FFmpeg and says what to install", async () => {
    installFetch({
      "source-file": audio,
      "source-transcript": () => ({ tinyasr: "ready", ffmpeg: false, running: null, transcript: null }),
    });
    showMedia();
    fireEvent.click(screen.getByText("받아쓰기"));
    expect(await screen.findByText(/FFmpeg가 이 컴퓨터에 없어/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "받아쓰기 시작" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("keeps archive members playable without offering direct-file transcription", async () => {
    const calls = installFetch({ "source-file": audio });
    showMedia("C:/사건/첨부.zip::녹음.wav");
    await readyAudio();
    expect(screen.queryByText("받아쓰기")).toBeNull();
    expect(calls.map((call) => call.url.pathname)).toEqual(["/api/runs/run-1/source-file"]);
  });
});
