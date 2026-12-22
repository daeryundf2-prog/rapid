import { type CSSProperties, type ReactNode, useEffect, useRef, useState } from "react";
import { announce } from "../../../a11y/announcer";

export const IMAGE_ZOOM_MIN = 1;
export const IMAGE_ZOOM_MAX = 8;
const ZOOM_STEP = 1.25;
// WHY: the frame's CSS max-height (styles/media.css .image-stage-frame); a turned evidence image fits inside it at 100%.
const FRAME_MAX_VH = 60;

export function nextImageZoom(zoom: number, direction: 1 | -1): number {
  const next = direction > 0 ? zoom * ZOOM_STEP : zoom / ZOOM_STEP;
  const clamped = Math.min(IMAGE_ZOOM_MAX, Math.max(IMAGE_ZOOM_MIN, next));
  return Math.abs(clamped - 1) < 0.01 ? 1 : Number(clamped.toFixed(3));
}

interface ImageStageProps {
  width?: number | null;
  height?: number | null;
  label: string;
  children: ReactNode;
}

export function ImageStage({ width, height, label, children }: ImageStageProps) {
  const [zoom, setZoom] = useState(1);
  const [turns, setTurns] = useState(0);
  const frameRef = useRef<HTMLElement | null>(null);
  const zoomTo = (next: number) => {
    setZoom(next);
    announce(`확대 ${Math.round(next * 100)}%`);
  };
  const sideways = turns % 2 === 1;
  const known = Boolean(width && height);
  const ratio = known ? (width as number) / (height as number) : 1;

  useEffect(() => {
    const frame = frameRef.current;
    if (!frame) return;
    // WHY: a wheel listener React attaches is passive, so the page would scroll or zoom with the image; the evidence view must be the only thing that moves.
    const onWheel = (event: WheelEvent) => {
      if (!event.ctrlKey) return;
      event.preventDefault();
      setZoom((value) => nextImageZoom(value, event.deltaY < 0 ? 1 : -1));
    };
    frame.addEventListener("wheel", onWheel, { passive: false });
    return () => frame.removeEventListener("wheel", onWheel);
  }, []);

  const fitted = zoom === 1 && turns === 0;
  const canvas: CSSProperties = fitted ? {} : { width: `${zoom * 100}%` };
  if (turns && known) {
    const aspect = sideways ? 1 / ratio : ratio;
    canvas.aspectRatio = String(aspect);
    canvas.width = `calc(min(100%, ${FRAME_MAX_VH}vh * ${aspect}) * ${zoom})`;
  }
  const turned: CSSProperties | undefined = !turns
    ? undefined
    : known
      ? {
          position: "absolute",
          top: "50%",
          left: "50%",
          transform: `translate(-50%, -50%) rotate(${turns * 90}deg)`,
          width: sideways ? `${ratio * 100}%` : "100%",
        }
      : { transform: `rotate(${turns * 90}deg)` };
  const percent = `${Math.round(zoom * 100)}%`;

  return (
    <div className="image-stage" data-testid="image-stage">
      <div className="image-stage-tools" role="toolbar" aria-label={`${label} 보기 조작`}>
        <button
          type="button"
          className="viewer-button"
          data-testid="image-zoom-out"
          onClick={() => zoomTo(nextImageZoom(zoom, -1))}
          disabled={zoom <= IMAGE_ZOOM_MIN}
          title="축소 (-)"
        >
          축소
        </button>
        <span className="image-stage-zoom" data-testid="image-zoom">
          {percent}
        </span>
        <button
          type="button"
          className="viewer-button"
          data-testid="image-zoom-in"
          onClick={() => zoomTo(nextImageZoom(zoom, 1))}
          disabled={zoom >= IMAGE_ZOOM_MAX}
          title="확대 (+, Ctrl+휠)"
        >
          확대
        </button>
        <button
          type="button"
          className="viewer-button"
          data-testid="image-fit"
          onClick={() => zoomTo(1)}
          disabled={zoom === 1}
        >
          화면에 맞춤
        </button>
        <button
          type="button"
          className="viewer-button"
          data-testid="image-rotate"
          onClick={() => setTurns((value) => (value + 1) % 4)}
          title="시계 방향으로 90도 회전 (보기만 바뀌고 원본은 그대로입니다)"
        >
          90° 회전
        </button>
        {turns ? (
          <span className="viewer-note" data-testid="image-turned">
            {turns * 90}° 돌려 보는 중 · 원본은 그대로
          </span>
        ) : null}
      </div>
      <section
        ref={frameRef}
        className="image-stage-frame"
        aria-label={`${label} · 확대 ${percent}`}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrolling region must be reachable by keyboard, and it takes +/- only while focused
        tabIndex={0}
        onKeyDown={(event) => {
          if (event.ctrlKey || event.metaKey || event.altKey) return;
          if (event.key === "+" || event.key === "=") zoomTo(nextImageZoom(zoom, 1));
          else if (event.key === "-") zoomTo(nextImageZoom(zoom, -1));
          else return;
          event.preventDefault();
          event.stopPropagation();
        }}
      >
        <div
          className="image-stage-canvas"
          style={canvas}
          data-turns={turns}
          data-fit={fitted ? "on" : undefined}
        >
          <div className="image-stage-turn" style={turned}>
            {children}
          </div>
        </div>
      </section>
    </div>
  );
}
