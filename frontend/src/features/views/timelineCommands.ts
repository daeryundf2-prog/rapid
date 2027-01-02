/**
 * Range actions of the timeline's 시간 개요 띠: apply / pan / widen a range through the filter
 * store (route `from`/`to`), and the `[` `]` `-` commands registered while the strip is on
 * screen (the dispatcher owns the keys; the commands own the action).
 */

import { useEffect, useMemo, useRef } from "react";
import { announce } from "../../a11y";
import { registerCommands } from "../../commands/registry";
import { KEY_MAP } from "../../contracts/command";
import { formatTimeRange, type TimezoneChoice } from "../../utils/time";
import { setTimeRange } from "../filters/filterStore";
import { type MsRange, panRange, toIsoBounds, zoomOutRange } from "./timelineRange";

const NOT_TIMELINE = "타임라인에서만 쓸 수 있습니다";
const NO_RANGE = "먼저 시간 범위를 고르세요 (막대를 누르거나 시각을 입력)";

interface StripState {
  range: MsRange | null;
  extent: MsRange | null;
  /** Display zone the strip reads its times in (announcements name ranges the same way). */
  tz: TimezoneChoice;
}

export function applyRange(range: MsRange | null, message: string): void {
  if (range) {
    const { from, to } = toIsoBounds(range);
    setTimeRange(from, to);
  } else {
    setTimeRange(undefined, undefined);
  }
  announce(message);
}

/** "2026-10-22 13:45 ~ 14:59 KST": a range in the display zone, like the grid and filter chip. */
export const rangeText = (range: MsRange, tz: TimezoneChoice) =>
  formatTimeRange(range.fromMs, range.toMs, tz);

export function useTimelineCommands({ range, extent, tz }: StripState) {
  const { previous, next } = useMemo(
    () => ({
      previous: range && extent ? panRange(range, -1, extent) : null,
      next: range && extent ? panRange(range, 1, extent) : null,
    }),
    [range, extent],
  );
  const usable = Boolean(range && extent);
  const previousReason = !usable ? NO_RANGE : previous ? undefined : "이전 방향에 더 볼 구간이 없습니다";
  const nextReason = !usable ? NO_RANGE : next ? undefined : "다음 방향에 더 볼 구간이 없습니다";
  const live = useRef({ range, extent, tz, previous, next });
  live.current = { range, extent, tz, previous, next };

  useEffect(() => {
    const pan = (direction: -1 | 1) => {
      const target = direction < 0 ? live.current.previous : live.current.next;
      if (target) {
        applyRange(target, `${direction < 0 ? "이전" : "다음"} 구간: ${rangeText(target, live.current.tz)}`);
      }
    };
    return registerCommands([
      {
        id: "timeline.prev",
        label: "타임라인: 이전 구간",
        group: "grid",
        icon: "chevron-left",
        shortcut: KEY_MAP.timelinePrev,
        disabledReason: ({ collection }) => (collection === "timeline" ? previousReason : NOT_TIMELINE),
        run: () => pan(-1),
      },
      {
        id: "timeline.next",
        label: "타임라인: 다음 구간",
        group: "grid",
        icon: "chevron-right",
        shortcut: KEY_MAP.timelineNext,
        disabledReason: ({ collection }) => (collection === "timeline" ? nextReason : NOT_TIMELINE),
        run: () => pan(1),
      },
      {
        id: "timeline.zoom-out",
        label: "타임라인: 범위 넓히기",
        group: "grid",
        icon: "clock",
        shortcut: KEY_MAP.timelineZoomOut,
        disabledReason: ({ collection }) =>
          collection !== "timeline" ? NOT_TIMELINE : usable ? undefined : NO_RANGE,
        run: () => {
          const { range: r, extent: e, tz } = live.current;
          if (!r || !e) return;
          const next = zoomOutRange(r, e);
          applyRange(next, next ? `범위를 넓혔습니다: ${rangeText(next, tz)}` : "전체 기간을 봅니다");
        },
      },
    ]);
  }, [nextReason, previousReason, usable]);
  return { previousReason, nextReason };
}
