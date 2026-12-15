import type { KeyboardEvent, RefObject } from "react";

export const PLAYBACK_RATES = [0.25, 0.5, 0.75, 1, 1.25, 1.5, 2, 4] as const;
export const SEEK_STEP_SECONDS = 5;
// WHY: evidence video rarely declares its frame rate to the browser, so one step is a frame at the common 30 fps.
export const FRAME_STEP_SECONDS = 1 / 30;

export function steppedRate(rate: number, direction: 1 | -1): number {
  const index = PLAYBACK_RATES.findIndex((value) => value === rate);
  const from = index === -1 ? PLAYBACK_RATES.indexOf(1) : index;
  return PLAYBACK_RATES[Math.min(PLAYBACK_RATES.length - 1, Math.max(0, from + direction))] ?? 1;
}

function moved(player: HTMLMediaElement, seconds: number): number {
  const end = Number.isFinite(player.duration) ? player.duration : Number.POSITIVE_INFINITY;
  return Math.min(end, Math.max(0, player.currentTime + seconds));
}

interface MediaControlsProps {
  playerRef: RefObject<HTMLMediaElement | null>;
  isVideo: boolean;
  rate: number;
  onRate: (rate: number) => void;
  disabled: boolean;
}

export function MediaControls({ playerRef, isVideo, rate, onRate, disabled }: MediaControlsProps) {
  const seek = (seconds: number) => {
    const player = playerRef.current;
    if (player) player.currentTime = moved(player, seconds);
  };
  const frame = (direction: 1 | -1) => {
    const player = playerRef.current;
    if (!player) return;
    player.pause();
    player.currentTime = moved(player, direction * FRAME_STEP_SECONDS);
  };
  return (
    <fieldset className="media-controls" aria-label="재생 조작">
      <label>
        배속
        <select
          data-testid="media-rate"
          value={rate}
          disabled={disabled}
          onChange={(event) => onRate(Number(event.target.value))}
          title="배속 ([ 느리게, ] 빠르게)"
        >
          {PLAYBACK_RATES.map((value) => (
            <option key={value} value={value}>
              {value}×
            </option>
          ))}
        </select>
      </label>
      <button
        type="button"
        className="viewer-button"
        data-testid="media-seek-back"
        disabled={disabled}
        onClick={() => seek(-SEEK_STEP_SECONDS)}
      >
        −{SEEK_STEP_SECONDS}초
      </button>
      <button
        type="button"
        className="viewer-button"
        data-testid="media-seek-forward"
        disabled={disabled}
        onClick={() => seek(SEEK_STEP_SECONDS)}
      >
        +{SEEK_STEP_SECONDS}초
      </button>
      {isVideo ? (
        <>
          <button
            type="button"
            className="viewer-button"
            data-testid="media-frame-back"
            disabled={disabled}
            onClick={() => frame(-1)}
            title="한 프레임 뒤로 (,) — 1/30초, 재생을 멈춥니다"
          >
            이전 프레임
          </button>
          <button
            type="button"
            className="viewer-button"
            data-testid="media-frame-forward"
            disabled={disabled}
            onClick={() => frame(1)}
            title="한 프레임 앞으로 (.) — 1/30초, 재생을 멈춥니다"
          >
            다음 프레임
          </button>
        </>
      ) : null}
    </fieldset>
  );
}

export function mediaKey(
  event: KeyboardEvent<HTMLElement>,
  player: HTMLMediaElement | null,
  rate: number,
  onRate: (rate: number) => void,
  isVideo: boolean,
): void {
  if (!player || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === "[") onRate(steppedRate(rate, -1));
  else if (event.key === "]") onRate(steppedRate(rate, 1));
  else if (isVideo && (event.key === "," || event.key === ".")) {
    player.pause();
    player.currentTime = moved(player, (event.key === "." ? 1 : -1) * FRAME_STEP_SECONDS);
  } else return;
  event.preventDefault();
  event.stopPropagation();
}
