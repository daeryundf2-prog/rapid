import { useRef, useState } from "react";
import {
  fetchMediaCue,
  fetchSourceBlob,
  fetchSourceThumbnailBlob,
  type SourcePreview,
} from "../../../api/viewer";
import { errorText, useBlobUrl } from "../useAsync";
import { Unavailable } from "./Unavailable";

/** Media is loaded as a blob (auth header); larger files are opened externally. */
export const MEDIA_INLINE_MAX_BYTES = 512 * 1024 * 1024;
/** Poster edge: the viewer shows it at panel width, so bigger than a gallery tile. */
export const VIDEO_POSTER_SIZE = 512;

/** "00:01:02.500" / "01:02,5" / "62.5" → seconds. */
export function parseCueTime(value: string | undefined): number | null {
  if (!value) return null;
  const parts = value.trim().replace(",", ".").split(":");
  let seconds = 0;
  for (const part of parts) {
    const number = Number(part);
    if (!Number.isFinite(number)) return null;
    seconds = seconds * 60 + number;
  }
  return seconds;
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
  const blob = useBlobUrl(inline ? `${runId}|${preview.path}` : null, (signal) =>
    fetchSourceBlob(runId, preview.path, signal),
  );
  // The poster frame: one small request that answers "what film is this" before the bytes arrive.
  const posterBlob = useBlobUrl(isVideo ? `poster|${runId}|${preview.path}` : null, (signal) =>
    fetchSourceThumbnailBlob(runId, preview.path, VIDEO_POSTER_SIZE, signal),
  );
  const poster = posterBlob.url;
  const playerRef = useRef<HTMLMediaElement | null>(null);
  const [cueError, setCueError] = useState<string | null>(null);
  // False once the element reports an error: a codec or container this browser does not play.
  const [playable, setPlayable] = useState(true);
  const sidecars = media.transcript_sidecars || [];
  const metadata = media.metadata || {};

  const seek = (start: string | undefined) => {
    const seconds = parseCueTime(start);
    if (seconds === null || !playerRef.current) return;
    playerRef.current.currentTime = seconds;
    void playerRef.current.play?.()?.catch?.(() => undefined);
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
    <div className="media-view">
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
        <p className="viewer-error">미디어를 불러오지 못했습니다: {blob.error}</p>
      ) : !blob.url ? (
        // The whole file has to arrive before it plays (auth is a header, so <video src> cannot
        // range-request). The poster frame arrives in one small request, so the examiner sees what
        // the film is while it loads instead of a sentence.
        <div className="media-loading">
          {poster ? <img className="media-poster" src={poster} alt={`${preview.name} 첫 장면`} /> : null}
          <p className="viewer-note">미디어 불러오는 중… ({(preview.size / 1024 / 1024).toFixed(0)} MB)</p>
        </div>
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
          onError={() => setPlayable(false)}
        />
      )}
      <p className="viewer-note">
        {mime || "미디어"} · 길이{" "}
        {metadata.duration_seconds == null ? "알 수 없음" : `${metadata.duration_seconds}초`}
        {metadata.sample_rate ? ` · 샘플레이트 ${metadata.sample_rate}` : ""}
        {metadata.audio_channels ? ` · 채널 ${metadata.audio_channels}` : ""}
      </p>
      <section aria-label="자막·전사 구간">
        <h3 className="viewer-subtitle">전사 구간</h3>
        {cueError ? <p className="viewer-error">구간 인용 실패: {cueError}</p> : null}
        {sidecars.length === 0 ? (
          <p className="viewer-note">이 미디어 옆에 전사(자막) 사이드카가 없습니다.</p>
        ) : null}
        {sidecars.map((sidecar, sidecarIndex) => (
          <div key={sidecar.path || sidecarIndex} className="media-sidecar">
            <p className="viewer-note">{sidecar.name || "전사"}</p>
            {(sidecar.cues || []).length ? (
              <ol className="media-cues">
                {(sidecar.cues || []).map((cue, cueIndex) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: cue order is the identity (API index)
                  <li key={cueIndex}>
                    <button
                      type="button"
                      className="media-cue"
                      onClick={() => seek(cue.start)}
                      disabled={!blob.url || !playable}
                      title={
                        blob.url && playable
                          ? `${cue.start}로 이동`
                          : "미디어를 재생할 수 없어 이동할 수 없습니다."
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
                ))}
              </ol>
            ) : (
              <pre className="viewer-pre">{sidecar.preview}</pre>
            )}
          </div>
        ))}
      </section>
    </div>
  );
}
