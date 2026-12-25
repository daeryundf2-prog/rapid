/**
 * WHY: Analysts need to narrow evidence timestamps without leaving the timeline grid.
 * The strip shares the histogram scope and supports drag, keyboard range selection, pan and jump.
 */

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { type KeyboardEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { announce } from "../../a11y";
import { runCommand } from "../../commands/registry";
import { KEY_MAP } from "../../contracts/command";
import { Icon } from "../../icons";
import { keyLabel } from "../../shortcuts";
import { formatTimeRange } from "../../utils/time";
import { axisTicks, bucketAriaLabel, clockChangeNote, rangeOf, type TimeBucket } from "./histogram";
import { TimelineJump } from "./TimelineJump";
import { applyRange, rangeText, type StripState, useTimelineCommands } from "./timelineCommands";
import {
  familyFallback,
  histogramCounts,
  histogramQuery,
  useTimelineHistogramScope,
} from "./timelineHistogramQuery";
import { clipToPlot, extentOf, rangeFromBounds, stripBars } from "./timelineRange";

/** Room one axis label needs ("10-18", "06시" plus spacing). */
const AXIS_LABEL_PX = 64;

function useAxisWidth() {
  const [axisWidth, setAxisWidth] = useState(960);
  const axisObserver = useRef<ResizeObserver | null>(null);
  const axisRef = useCallback((element: HTMLDivElement | null) => {
    axisObserver.current?.disconnect();
    axisObserver.current = null;
    if (!element) return;
    const measure = () => {
      if (element.clientWidth > 0) setAxisWidth(element.clientWidth);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    axisObserver.current = new ResizeObserver(measure);
    axisObserver.current.observe(element);
  }, []);
  return { axisWidth, axisRef };
}

export function TimelineStrip({ runId }: { runId: string }) {
  const { conditions, basis, clientFilters, timezone: tz, zone, openRows } = useTimelineHistogramScope();
  const { from, to, ...other } = conditions ?? {};
  const hasRange = Boolean(from || to);
  const histogram = useQuery(
    histogramQuery(
      runId,
      Object.keys(other).length ? other : undefined,
      hasRange ? undefined : clientFilters,
    ),
  );
  const zoom = useQuery({
    ...histogramQuery(runId, conditions, clientFilters),
    enabled: hasRange,
    placeholderData: keepPreviousData,
  });
  const displayed = hasRange ? zoom : histogram;
  const source = displayed.data;
  const extent = useMemo(() => {
    const whole = histogram.data ? extentOf(histogram.data) : null;
    // WHY: Explicit evidence timestamp bounds can admit events outside the whole-run plausibility window.
    const selected = hasRange && source ? extentOf(source) : null;
    if (!whole || !selected) return whole ?? selected;
    return { fromMs: Math.min(whole.fromMs, selected.fromMs), toMs: Math.max(whole.toMs, selected.toMs) };
  }, [histogram.data, hasRange, source]);
  const range = useMemo(
    () =>
      rangeFromBounds(
        typeof from === "string" ? from : undefined,
        typeof to === "string" ? to : undefined,
        extent,
      ),
    [from, to, extent],
  );
  const { granularity, buckets } = useMemo(() => {
    if (!source) return { granularity: "day" as const, buckets: [] };
    const bars = stripBars(source, range, extent, tz);
    return { granularity: bars.granularity, buckets: clipToPlot(bars.buckets, source) };
  }, [source, range, extent, tz]);
  const changeNote = useMemo(() => clockChangeNote(buckets, tz), [buckets, tz]);
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const [drag, setDrag] = useState<{ anchor: number; focus: number } | null>(null);
  // WHY: evidence view: Released outside the thin bars, a drag still ends (a stuck one followed the pointer).
  const dragging = useRef(false);
  const finishDrag = useRef<(() => void) | null>(null);
  finishDrag.current = null;
  useEffect(() => {
    const finish = () => {
      if (!dragging.current) return;
      dragging.current = false;
      finishDrag.current?.();
    };
    window.addEventListener("mouseup", finish);
    return () => window.removeEventListener("mouseup", finish);
  }, []);
  const [active, setActive] = useState(0);
  // Phone width: the strip starts folded to its one-line summary (CSS ignores this when wider).
  const [folded, setFolded] = useState(true);
  const bodyId = useId();
  const barsRef = useRef<HTMLDivElement>(null);
  const { axisWidth, axisRef } = useAxisWidth();
  // A label too close to the right edge would be cut: it stays off (the header names the end).
  const ticks = useMemo(
    () =>
      axisTicks(buckets, tz, Math.max(2, Math.floor(axisWidth / AXIS_LABEL_PX))).filter(
        (tick) => (tick.index / buckets.length) * axisWidth + AXIS_LABEL_PX * 0.75 <= axisWidth,
      ),
    [buckets, tz, axisWidth],
  );
  // A keyboard range needs two ends: the first activation anchors a bar, the second closes it.
  // The anchor is the bar's time span, not its index: the bars change under it (range, zoom data,
  // time zone), and an index would then close the range on a time the analyst never anchored.
  const [keyAnchor, setKeyAnchor] = useState<TimeBucket | null>(null);
  const live = useRef<StripState>({ range, extent, tz });
  live.current = { range, extent, tz };

  useTimelineCommands(live);

  if (histogram.isPending || displayed.isPending)
    return (
      <div className="tl-strip tl-strip-loading" aria-busy="true">
        <span className="visually-hidden">시간 개요를 불러오는 중</span>
      </div>
    );
  if (histogram.error || displayed.error) {
    // An error is not an empty range: say it, and offer the retry the strip otherwise lacks.
    return (
      <div className="tl-strip tl-strip-error" role="status">
        <span>시간 개요를 불러오지 못했습니다.</span>
        <button
          type="button"
          className="tl-strip-retry"
          onClick={() => void (histogram.error ? histogram : displayed).refetch()}
        >
          다시 시도
        </button>
      </div>
    );
  }
  if (!source) return null;
  const { allFamilies, legacyScope } = familyFallback(conditions, source, hasRange);
  const countText = displayed.isPlaceholderData
    ? "현재 구간 집계 중…"
    : `${histogramCounts(source, allFamilies ? "행 필터 미적용" : basis)}${allFamilies ? " (모든 계열)" : ""}`;

  const zoomTo = (a: number, b: number) => {
    const picked = rangeOf(buckets, a, b);
    if (!picked) return;
    const count = buckets.slice(Math.min(a, b), Math.max(a, b) + 1).reduce((sum, x) => sum + x.count, 0);
    openRows(picked.from, picked.to, legacyScope);
    announce(`시간 범위를 좁혔습니다: ${count.toLocaleString("ko-KR")}건`);
  };

  finishDrag.current = () => {
    if (!drag) return;
    setDrag(null);
    setKeyAnchor(null);
    zoomTo(drag.anchor, drag.focus);
  };

  const closeKeyRange = (anchor: TimeBucket, end: TimeBucket) => {
    const fromMs = Math.min(anchor.startMs, end.startMs);
    const toMs = Math.max(anchor.endMs, end.endMs);
    openRows(new Date(fromMs).toISOString(), new Date(toMs - 1).toISOString(), legacyScope);
    announce("선택한 시간 구간의 행을 엽니다");
  };

  const onBarKey = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (event.key === "Escape" && keyAnchor !== null) {
      event.preventDefault();
      setKeyAnchor(null);
      announce("구간 선택을 취소했습니다");
      return;
    }
    const target = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: buckets.length - 1 }[
      event.key
    ];
    if (target !== undefined) {
      event.preventDefault();
      const next = Math.min(Math.max(target, 0), buckets.length - 1);
      setActive(next);
      barsRef.current?.querySelector<HTMLElement>(`[data-bar-index="${next}"]`)?.focus();
    }
  };

  const lo = drag ? Math.min(drag.anchor, drag.focus) : -1;
  const hi = drag ? Math.max(drag.anchor, drag.focus) : -1;
  const first = buckets[0];
  const last = buckets.at(-1);
  // The header names what the bars span: the range itself once zoomed, else the bars — in the
  // display zone, the zone named ("2026-10-18 00:00 ~ 10-26 23:59 KST").
  const spanFrom = range?.fromMs ?? first?.startMs ?? null;
  const spanTo = range?.toMs ?? (last ? last.endMs - 1 : null);
  return (
    <section
      className="tl-strip"
      aria-label="시간 개요"
      data-testid="timeline-strip"
      aria-busy={displayed.isPlaceholderData}
      data-folded={folded ? "" : undefined}
    >
      <div className="tl-strip-bar">
        <span className="tl-strip-range">
          <span className="tl-strip-span">
            {range ? rangeText(range, tz) : `전체 기간 ${formatTimeRange(spanFrom, spanTo, tz)}`}
          </span>
          <span
            className="tl-strip-count"
            title={
              allFamilies && !displayed.isPlaceholderData
                ? "시간 개요는 계열 조건 없이 모든 계열의 이벤트를 셉니다"
                : undefined
            }
          >
            {countText} · {zone}
          </span>
        </span>
        <button
          type="button"
          className="grid-btn icon-btn tl-strip-fold"
          aria-expanded={!folded}
          aria-controls={bodyId}
          aria-label={folded ? "시간 개요 펼치기" : "시간 개요 접기"}
          title={folded ? "시간 개요 펼치기" : "시간 개요 접기"}
          onClick={() => setFolded((value) => !value)}
        >
          <Icon name={folded ? "chevron-down" : "chevron-up"} />
        </button>
        <span className="tl-strip-actions">
          <button
            type="button"
            className="grid-btn icon-btn"
            aria-label="이전 구간"
            title={`이전 구간 (${keyLabel(KEY_MAP.timelinePrev)})`}
            disabled={!range}
            onClick={() => void runCommand("timeline.prev")}
          >
            <Icon name="chevron-left" />
          </button>
          <button
            type="button"
            className="grid-btn icon-btn"
            aria-label="다음 구간"
            title={`다음 구간 (${keyLabel(KEY_MAP.timelineNext)})`}
            disabled={!range}
            onClick={() => void runCommand("timeline.next")}
          >
            <Icon name="chevron-right" />
          </button>
          <button
            type="button"
            className="grid-btn"
            title={`범위 넓히기 (${keyLabel(KEY_MAP.timelineZoomOut)})`}
            disabled={!range}
            onClick={() => void runCommand("timeline.zoom-out")}
          >
            넓히기
          </button>
          <button
            type="button"
            className="grid-btn"
            disabled={!range}
            onClick={() => applyRange(null, "전체 기간을 봅니다")}
          >
            전체
          </button>
          <TimelineJump tz={tz} />
        </span>
      </div>
      {legacyScope && !displayed.isPlaceholderData ? (
        <p className="view-help">막대를 선택하면 기존 필터를 해제하고 해당 구간 전체를 엽니다.</p>
      ) : null}
      {!displayed.isPlaceholderData && changeNote ? <p className="view-help">{changeNote}</p> : null}
      <div id={bodyId} className="tl-strip-body" hidden={displayed.isPlaceholderData}>
        {/* biome-ignore lint/a11y/useSemanticElements: a group of bar buttons, not a form fieldset */}
        <div
          ref={barsRef}
          className="tl-strip-bars"
          role="group"
          aria-label={`시간 막대 ${buckets.length}개`}
        >
          {buckets.length === 0 ? (
            <p className="tl-strip-empty">이 범위에는 시각이 있는 이벤트가 없습니다.</p>
          ) : null}
          {buckets.map((bucket, index) => {
            const label = bucketAriaLabel(bucket, granularity, tz);
            return (
              <button
                key={bucket.startMs}
                type="button"
                className="tl-strip-col"
                disabled={displayed.isPlaceholderData}
                data-bar-index={index}
                data-selected={index >= lo && index <= hi ? "" : undefined}
                data-anchor={keyAnchor && keyAnchor.startMs === bucket.startMs ? "" : undefined}
                aria-label={`${label}: 시작과 끝 막대를 눌러 구간 보기`}
                title={label}
                tabIndex={index === active ? 0 : -1}
                onFocus={() => setActive(index)}
                onKeyDown={(event) => onBarKey(event, index)}
                onMouseDown={(event) => {
                  if (event.button !== 0) return;
                  dragging.current = true;
                  setDrag({ anchor: index, focus: index });
                }}
                onMouseEnter={() => setDrag((d) => (d ? { ...d, focus: index } : d))}
                onMouseUp={() => {
                  dragging.current = false;
                  const anchor = drag?.anchor ?? index;
                  setDrag(null);
                  setKeyAnchor(null);
                  zoomTo(anchor, index);
                }}
                onClick={(event) => {
                  // Keyboard activation (mouse clicks are handled on mouseup).
                  if (event.detail !== 0) return;
                  if (keyAnchor === null) {
                    setKeyAnchor(bucket);
                    announce(`${label}: 이 구간을 시작으로 잡았습니다. 끝 구간에서 Enter`);
                    return;
                  }
                  const anchor = keyAnchor;
                  setKeyAnchor(null);
                  closeKeyRange(anchor, bucket);
                }}
              >
                <span
                  className="tl-strip-fill"
                  style={{ height: `${bucket.count ? Math.max(8, (bucket.count / max) * 100) : 0}%` }}
                />
              </button>
            );
          })}
        </div>
        {/* Day (or clock-aligned hour) labels under the bars, as many as fit, display zone. */}
        <div ref={axisRef} className="tl-strip-axis" aria-hidden="true">
          {ticks.map((tick) => (
            <span
              key={tick.index}
              className="tl-strip-tick"
              style={{ left: `${(tick.index / buckets.length) * 100}%` }}
            >
              {tick.label}
            </span>
          ))}
        </div>
      </div>
    </section>
  );
}
