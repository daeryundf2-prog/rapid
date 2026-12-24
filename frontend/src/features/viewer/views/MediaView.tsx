import { useRef, useState } from "react";
import {
  fetchMediaCue,
  fetchSourceBlob,
  fetchSourceThumbnailBlob,
  type SourcePreview,
} from "../../../api/viewer";
import { errorText, useBlobUrl } from "../useAsync";
import { ViewerSkeleton } from "../ViewerSkeleton";
import { MediaControls, mediaKey } from "./MediaControls";
import { Unavailable } from "./Unavailable";

/** Media is loaded as a blob (auth header); larger files are opened externally. */
export const MEDIA_INLINE_MAX_BYTES = 512 * 1024 * 1024;
/** Poster edge: the viewer shows it at panel width, so bigger than a gallery tile. */
export const VIDEO_POSTER_SIZE = 512;

/** "00:01:02.500" / "01:02,5" / "62.5" → seconds. */
export function parseCueTime(value: string | undefined): number | null {
  const reading = value?.trim();
  if (!reading || !/^(?:\d+:){0,2}\d+(?:[.,]\d+)?$/.test(reading)) return null;
  const parts = reading.replace(",", ".").split(":").map(Number);
  if (parts.slice(1).some((part) => part >= 60)) return null;
  const seconds = parts.reduce((total, part) => total * 60 + part, 0);
  return Number.isFinite(seconds) ? seconds : null;
}

// WHY: evidence media blob: URLs must only keep audio/video MIME types so HTML/SVG bytes cannot run as active documents.
function safeMediaBlob(blob: Blob): Blob {
  const type = (blob.type.split(";")[0] ?? "").trim().toLowerCase();
  return type.startsWith("audio/") || type.startsWith("video/")
    ? blob
    : blob.slice(0, blob.size, "application/octet-stream");
}

// WHY: evidence poster blob: URLs must only keep raster image MIME types so SVG/HTML bytes cannot run as active documents.
function safePosterBlob(blob: Blob): Blob {
  const type = (blob.type.split(";")[0] ?? "").trim().toLowerCase();
  return type.startsWith("image/") && type !== "image/svg+xml"
    ? blob
    : blob.slice(0, blob.size, "application/octet-stream");
}

interface MediaViewProps {
  runId: string;
  preview: SourcePreview;
  onCopy: (text: string, sentence: string) => void;
  onOpenOriginal: () => void;
}

export function MediaView({ runId, preview, onCopy, onOpenOriginal }: MediaViewProps) {
  const media = preview.media || {};
  const mime = media.mime_type || preview.mime_type || "";
  const isVideo = mime.startsWith("video/");
  const inline = preview.size <= MEDIA_INLINE_MAX_BYTES;
  const blob = useBlobUrl(inline ? `${runId}|${preview.path}` : null, async (signal) =>
    safeMediaBlob(await fetchSourceBlob(runId, preview.path, signal)),
  );
  // The poster frame: one small request that answers "what film is this" before the bytes arrive.
  const posterBlob = useBlobUrl(isVideo ? `poster|${runId}|${preview.path}` : null, async (signal) =>
    safePosterBlob(await fetchSourceThumbnailBlob(runId, preview.path, VIDEO_POSTER_SIZE, signal)),
  );
  const poster = posterBlob.url;
  const playerRef = useRef<HTMLMediaElement | null>(null);
  const [cueError, setCueError] = useState<string | null>(null);
  const [seekError, setSeekError] = useState<string | null>(null);
  // False once the element reports an error: a codec or container this browser does not play.
  const [playable, setPlayable] = useState(true);
  const [mediaReady, setMediaReady] = useState(false);
  const [rate, setRate] = useState(1);
  const applyRate = (next: number) => {
    setRate(next);
    if (playerRef.current) playerRef.current.playbackRate = next;
  };
  const ready = (player: HTMLMediaElement) => {
    player.playbackRate = rate;
    setMediaReady(true);
  };
  const sidecars = media.transcript_sidecars || [];
  const refused = media.refused_sidecar_links || [];
  const metadata = media.metadata || {};

  const seek = (seconds: number) => {
    const player = playerRef.current;
    if (!player) return;
    setSeekError(null);
    if (Number.isFinite(player.duration) && seconds > player.duration) {
      setSeekError("이 구간은 원본 미디어 길이를 벗어납니다.");
      return;
    }
    try {
      // Selecting a cue positions the player; playback stays under the examiner's controls.
      player.currentTime = seconds;
    } catch (error) {
      setSeekError(`구간으로 이동하지 못했습니다: ${errorText(error)}`);
    }
  };

  const copyCue = async (sidecarIndex: number, cueIndex: number) => {
    setCueError(null);
    try {
      const pkg = await fetchMediaCue(runId, preview.path, sidecarIndex, cueIndex);
      onCopy(
        pkg.copy_safe_citation?.text || `${preview.name} ${pkg.start}-${pkg.end} ${pkg.text ?? ""}`,
        "자막 구간 인용을 복사했습니다.",
      );
    } catch (error) {
      setCueError(errorText(error));
    }
  };

  return (
    // biome-ignore lint/a11y/noStaticElementInteractions: keys reach here from the focused player or its controls
    <div
      className="media-view"
      onKeyDown={(event) => mediaKey(event, playerRef.current, rate, applyRate, isVideo)}
    >
      {!inline ? (
        <Unavailable onOpenOriginal={onOpenOriginal}>
          {(preview.size / 1024 / 1024).toFixed(0)} MB 파일은 뷰어에서 재생하지 않습니다. 원본 열기로
          확인하세요.
        </Unavailable>
      ) : !playable ? (
        <Unavailable onOpenOriginal={onOpenOriginal}>
          브라우저가 재생하지 못하는 형식입니다. 코덱이나 컨테이너를 지원하지 않습니다. 원본 열기로 내려받아
          재생기로 확인하세요.
        </Unavailable>
      ) : blob.status === "error" ? (
        <Unavailable tone="error" onOpenOriginal={onOpenOriginal}>
          미디어를 불러오지 못했습니다: {blob.error}
        </Unavailable>
      ) : !blob.url ? (
        /* WHY: A media element cannot send the required auth header for byte-range requests.
         * Load the file through the authenticated API and show the smaller poster while it arrives. */
        poster ? (
          <div className="media-loading">
            <img className="media-poster" src={poster} alt={`${preview.name} 첫 장면`} />
            <p className="viewer-note">미디어 불러오는 중… ({(preview.size / 1024 / 1024).toFixed(0)} MB)</p>
          </div>
        ) : (
          <ViewerSkeleton label="미디어 불러오는 중…" shape={isVideo ? "media" : "audio"} />
        )
      ) : isVideo ? (
        // biome-ignore lint/a11y/useMediaCaption: evidence media has no caption track; transcript cues are listed below
        <video
          ref={(element) => {
            playerRef.current = element;
          }}
          className="media-player"
          src={blob.url}
          poster={poster ?? undefined}
          controls
          preload="metadata"
          aria-label={`${preview.name} 재생`}
          onLoadedMetadata={(event) => ready(event.currentTarget)}
          onError={() => setPlayable(false)}
        />
      ) : (
        // biome-ignore lint/a11y/useMediaCaption: evidence media has no caption track; transcript cues are listed below
        <audio
          ref={(element) => {
            playerRef.current = element;
          }}
          className="media-player"
          src={blob.url}
          controls
          preload="metadata"
          aria-label={`${preview.name} 재생`}
          onLoadedMetadata={(event) => ready(event.currentTarget)}
          onError={() => setPlayable(false)}
        />
      )}
      {inline && playable && blob.url ? (
        <MediaControls
          playerRef={playerRef}
          isVideo={isVideo}
          rate={rate}
          onRate={applyRate}
          disabled={!mediaReady}
        />
      ) : null}
      <p className="viewer-note">
        길이 {metadata.duration_seconds == null ? "알 수 없음" : `${metadata.duration_seconds}초`}
      </p>
      {mime || metadata.sample_rate || metadata.audio_channels ? (
        <details className="viewer-details">
          <summary>파일 형식</summary>
          {[
            mime,
            metadata.sample_rate ? `샘플레이트 ${metadata.sample_rate}` : "",
            metadata.audio_channels ? `채널 ${metadata.audio_channels}` : "",
          ]
            .filter(Boolean)
            .join(" · ")}
        </details>
      ) : null}
      <details className="viewer-details">
        <summary>전사·자막 확인{sidecars.length ? ` (${sidecars.length}개)` : ""}</summary>
        {sidecars.length ? (
          <p className="viewer-note">
            별도 파일에서 읽은 전사·자막 미리보기입니다. 전체 구간이 아닐 수 있으며, 시간과 내용은 원본
            미디어와 대조한 뒤 인용하세요.
          </p>
        ) : null}
        {seekError ? (
          <p className="viewer-error" role="status">
            {seekError}
          </p>
        ) : null}
        {cueError ? <p className="viewer-error">구간 인용 실패: {cueError}</p> : null}
        {refused.length ? (
          <p className="viewer-warning" role="note">
            폴더 밖을 가리키는 링크라 읽지 않은 전사 파일: {refused.join(", ")}
          </p>
        ) : sidecars.length === 0 ? (
          <p className="viewer-note">이 미디어 옆에 전사(자막) 사이드카가 없습니다.</p>
        ) : null}
        {sidecars.map((sidecar, sidecarIndex) => (
          <div key={sidecar.path || sidecarIndex} className="media-sidecar">
            <p className="viewer-note">{sidecar.name || "전사"}</p>
            {(sidecar.cue_total ?? 0) > (sidecar.cues?.length ?? 0) ? (
              <p className="viewer-note">
                구간 {sidecar.cue_total?.toLocaleString("ko-KR")}개 중 앞{" "}
                {(sidecar.cues?.length ?? 0).toLocaleString("ko-KR")}개만 표시합니다.
              </p>
            ) : null}
            {(sidecar.cues || []).length ? (
              <ol className="media-cues">
                {(sidecar.cues || []).map((cue, cueIndex) => {
                  const cueTime = parseCueTime(cue.start);
                  // WHY: Cue timestamps cannot be checked against the media duration until metadata is available.
                  const canSeek = Boolean(blob.url && playable && mediaReady && cueTime !== null);
                  return (
                    // biome-ignore lint/suspicious/noArrayIndexKey: cue order is the identity (API index)
                    <li key={cueIndex}>
                      <button
                        type="button"
                        className="media-cue"
                        onClick={() => cueTime !== null && seek(cueTime)}
                        disabled={!canSeek}
                        title={
                          cueTime === null
                            ? "시작 시각을 해석할 수 없습니다."
                            : canSeek
                              ? `${cue.start}로 이동`
                              : "재생을 준비 중이거나 이 파일을 재생할 수 없습니다."
                        }
                      >
                        <span className="mono">
                          {cue.start}–{cue.end}
                        </span>{" "}
                        {cue.text}
                      </button>
                      <button
                        type="button"
                        className="viewer-button"
                        onClick={() => copyCue(sidecarIndex + 1, cueIndex + 1)}
                        aria-label={`${cue.start} 구간 인용 복사`}
                      >
                        인용
                      </button>
                    </li>
                  );
                })}
              </ol>
            ) : (
              <pre className="viewer-pre">{sidecar.preview}</pre>
            )}
          </div>
        ))}
      </details>
    </div>
  );
}
