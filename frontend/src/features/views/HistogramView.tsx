// biome-ignore-all lint/a11y/useSemanticElements: bar groups are role="group" containers of buttons, not form fieldsets
/**
 * 히스토그램 보기 (S9, plan X15).
 *
 * Timeline: time bars (auto hour/day, display zone) from GET /api/runs/{id}/timeline-histogram.
 * Click a bar or drag across bars → `rapidtriage:filter` {from, to} (see
 * filterEvent.ts), which S8's filter bar applies to the grid and the URL.
 * Keys: ←/→ move, Shift+←/→ extend the range, Home/End, Enter/Space apply,
 * Escape clears the pending range.
 *
 * Other collections: a category bar list — artifact kinds / artifact types
 * from the run tree counts, or extensions / types of the loaded rows (files,
 * docs, search). Clicking a bar opens the kind node or sets the type/ext filter.
 */

import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { type KeyboardEvent, useEffect, useMemo, useRef, useState } from "react";
import { announce, useRovingTabindex } from "../../a11y";
import { getRunTree } from "../../api/runs";
import type { GridRow } from "../../contracts/collection";
import { useRoute as useAppRoute } from "../../state/hooks";
import { timeRangeText } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { timeWindow } from "../filters/rowConditions";
import { useRoute } from "../grid/adapter";
import { BaselineHistogram } from "../review/BaselineHistogram";
import { errorText } from "../viewer/useAsync";
import { emitTimeRangeFilter, toggleExtFilter, toggleTypeFilter } from "./filterEvent";
import {
  barsFromRows,
  barsFromTree,
  bucketAriaLabel,
  bucketLabel,
  type CategoryBar,
  clockChangeNote,
  GRANULARITY_LABELS,
  type GranularityChoice,
  rangeOf,
  rebucket,
} from "./histogram";
import {
  fetchTimelineHistogram as fetchScopedTimelineHistogram,
  histogramCounts,
  histogramQuery,
  useTimelineHistogramScope,
} from "./timelineHistogramQuery";
import { clipToPlot } from "./timelineRange";
import { useAutoLoad, useViewRows } from "./useViewRows";
import { EmptyState, ErrorState, LoadingCard } from "./ViewState";

/**
 * WHY: Histogram bounds are inclusive evidence timestamps; `instantsOnly` excludes unconfirmed
 * wall clocks as the grid does. `group: "kind"` groups the same events by family rather than source.
 */
export function fetchTimelineHistogram(
  runId: string,
  signal?: AbortSignal,
  window?: { from: string; to: string },
  group?: "kind",
  instantsOnly = false,
) {
  return fetchScopedTimelineHistogram(
    runId,
    signal,
    window || group || instantsOnly
      ? { ...window, ...(group ? { group } : {}), ...(instantsOnly ? { instants: "1" } : {}) }
      : undefined,
  );
}

const CHART_HEIGHT = 160;

function ShowInColumns() {
  const { patchRoute } = useAppRoute();
  return (
    <button type="button" className="view-link" onClick={() => patchRoute({ view: undefined })}>
      열 보기에서 결과 보기
    </button>
  );
}

// --- timeline ---------------------------------------------------------------

function TimelineHistogram({ runId }: { runId: string }) {
  const queryClient = useQueryClient();
  const { conditions, filters, basis, clientFilters, timezone, zone, openRows } = useTimelineHistogramScope();
  const query = histogramQuery(runId, conditions, clientFilters);
  const [cancelled, setCancelled] = useState(false);
  const { route } = useAppRoute();
  const histogram = useQuery({
    ...query,
    enabled: !cancelled,
    // WHY: A time selection should not remove the focused timestamp bar before the grid takes over.
    placeholderData: route.view === "histogram" ? undefined : keepPreviousData,
  });
  const [choice, setChoice] = useState<GranularityChoice>("auto");
  const { granularity, buckets } = useMemo(() => {
    if (!histogram.data) return { granularity: "day" as const, buckets: [] };
    const bars = rebucket(histogram.data, choice, timezone);
    return { granularity: bars.granularity, buckets: clipToPlot(bars.buckets, histogram.data) };
  }, [histogram.data, choice, timezone]);
  const changeNote = useMemo(() => clockChangeNote(buckets, timezone), [buckets, timezone]);
  const max = useMemo(() => Math.max(1, ...buckets.map((b) => b.count)), [buckets]);
  const [selection, setSelection] = useState<{ anchor: number; focus: number } | null>(null);
  const [active, setActive] = useState(0);
  const dragging = useRef(false);
  const selectionRef = useRef(selection);
  selectionRef.current = selection;
  const barsRef = useRef<HTMLDivElement | null>(null);
  const data = histogram.data;
  const hasFilter = Boolean(filters.from || filters.to);
  const period = timeWindow(filters.from, filters.to);
  const allFamilies = Boolean(
    conditions?.family &&
      data &&
      (data.legacyScope || (!data.supports_histogram_rows && data.matched_events === undefined)),
  );
  const legacyScope = data?.legacyScope ?? (allFamilies ? (hasFilter ? "range" : "whole") : undefined);
  const countBasis = allFamilies ? "행 필터 미적용" : basis;
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset when the bars change
  useEffect(() => {
    setSelection(null);
    setActive(0);
  }, [buckets]);

  const apply = (a: number, b: number) => {
    const range = rangeOf(buckets, a, b);
    if (!range) return;
    openRows(range.from, range.to, legacyScope);
    const lo = Math.min(a, b);
    const hi = Math.max(a, b);
    const count = buckets.slice(lo, hi + 1).reduce((sum, x) => sum + x.count, 0);
    announce(`시간 범위 필터를 적용했습니다: ${count.toLocaleString("ko-KR")}건`);
  };

  useEffect(() => {
    const finish = () => {
      if (!dragging.current) return;
      dragging.current = false;
      const sel = selectionRef.current;
      if (sel) apply(sel.anchor, sel.focus);
    };
    window.addEventListener("mouseup", finish);
    return () => window.removeEventListener("mouseup", finish);
  });

  const focusBar = (index: number) => {
    const next = Math.min(Math.max(index, 0), buckets.length - 1);
    setActive(next);
    barsRef.current?.querySelector<HTMLElement>(`[data-bar-index="${next}"]`)?.focus();
    return next;
  };

  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const moves: Record<string, number> = {
      ArrowRight: index + 1,
      ArrowLeft: index - 1,
      Home: 0,
      End: buckets.length - 1,
    };
    const target = moves[event.key];
    if (target !== undefined) {
      event.preventDefault();
      const next = focusBar(target);
      if (event.shiftKey) setSelection((sel) => ({ anchor: sel?.anchor ?? index, focus: next }));
      else setSelection(null);
      return;
    }
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      const sel = selection ?? { anchor: index, focus: index };
      apply(sel.anchor, sel.focus);
    } else if (event.key === "Escape" && selection) {
      event.preventDefault();
      setSelection(null);
    }
  };

  if (cancelled) {
    return (
      <EmptyState title="히스토그램 불러오기를 취소했습니다.">
        <button type="button" className="view-link" onClick={() => setCancelled(false)}>
          다시 불러오기
        </button>
      </EmptyState>
    );
  }
  if (histogram.isPending) {
    return (
      <LoadingCard
        label="타임라인 히스토그램을 만드는 중…"
        onCancel={() => {
          void queryClient.cancelQueries({ queryKey: query.queryKey });
          setCancelled(true);
        }}
      />
    );
  }
  if (histogram.error) {
    return (
      <ErrorState
        message={`히스토그램을 불러오지 못했습니다. ${errorText(histogram.error)}`}
        onRetry={() => void histogram.refetch()}
      />
    );
  }
  if (!data || data.parsed_events === 0 || buckets.length === 0) {
    return (
      <EmptyState
        title="플롯할 타임라인 데이터가 없습니다."
        hint={data ? histogramCounts(data, countBasis) : "기간 또는 필터를 조정하세요."}
      />
    );
  }

  const lo = selection ? Math.min(selection.anchor, selection.focus) : -1;
  const hi = selection ? Math.max(selection.anchor, selection.focus) : -1;
  const selectedCount = selection ? buckets.slice(lo, hi + 1).reduce((sum, b) => sum + b.count, 0) : 0;
  const tickIndexes = [...new Set([0, Math.floor((buckets.length - 1) / 2), buckets.length - 1])];

  return (
    <div className="view-pane hist-view">
      <div className="view-toolbar">
        <span className="view-count">
          {histogramCounts(data, countBasis)} · {zone}
        </span>
        <label className="view-field">
          단위
          <select value={choice} onChange={(event) => setChoice(event.target.value as GranularityChoice)}>
            {(["auto", "hour", "day", "native"] as GranularityChoice[]).map((key) => (
              <option key={key} value={key}>
                {GRANULARITY_LABELS[key]}
                {key === "auto" ? ` (${GRANULARITY_LABELS[granularity]})` : ""}
              </option>
            ))}
          </select>
        </label>
      </div>
      <p className="view-help">
        막대를 누르거나 여러 막대를 끌어 해당 구간의 행을 엽니다. 구간은 시작 시각을 포함하고 끝 시각을
        제외합니다. Shift+화살표로 범위를 넓힙니다.
        {legacyScope ? " 막대를 선택하면 기존 필터를 해제하고 해당 구간 전체를 엽니다." : ""}
        {changeNote && ` ${changeNote}`}
      </p>
      {allFamilies ? (
        <p className="view-help hist-filter" role="note">
          계열 조건을 적용할 수 없어 모든 계열의 이벤트를 표시합니다.
        </p>
      ) : null}
      <div
        ref={barsRef}
        className="hist-bars"
        role="group"
        aria-label={`타임라인 히스토그램, 막대 ${buckets.length}개 (${GRANULARITY_LABELS[granularity]}, ${zone})`}
        style={{ height: CHART_HEIGHT }}
      >
        {buckets.map((bucket, index) => {
          const selected = index >= lo && index <= hi;
          const label = bucketAriaLabel(bucket, granularity, timezone);
          return (
            <button
              key={bucket.startMs}
              type="button"
              className="hist-bar"
              data-bar-index={index}
              data-selected={selected || undefined}
              data-in-filter={
                (hasFilter &&
                  (period.from === null || bucket.endMs > period.from) &&
                  (period.until === null || bucket.startMs < period.until)) ||
                undefined
              }
              aria-label={label}
              aria-pressed={selected}
              title={label}
              tabIndex={index === active ? 0 : -1}
              onFocus={() => setActive(index)}
              onKeyDown={(event) => onKeyDown(event, index)}
              onClick={(event) => {
                if (event.detail === 0) apply(index, index);
              }}
              onMouseDown={(event) => {
                if (event.button !== 0) return;
                dragging.current = true;
                setSelection({ anchor: index, focus: index });
              }}
              onMouseEnter={() => {
                if (dragging.current) setSelection((sel) => (sel ? { ...sel, focus: index } : sel));
              }}
              onMouseUp={() => {
                if (!dragging.current) return;
                dragging.current = false;
                const anchor = selectionRef.current?.anchor ?? index;
                setSelection({ anchor, focus: index });
                apply(anchor, index);
              }}
            >
              <span
                className="hist-bar-fill"
                style={{ height: `${bucket.count ? Math.max(2, (bucket.count / max) * 100) : 0}%` }}
              />
            </button>
          );
        })}
      </div>
      <div className="hist-axis" aria-hidden="true">
        {tickIndexes.map((i) => {
          const bucket = buckets[i];
          return bucket ? <span key={i}>{bucketLabel(bucket.startMs, granularity, timezone)}</span> : null;
        })}
      </div>
      <div className="hist-status" aria-live="polite">
        {selection ? (
          <span>
            선택: {bucketLabel(buckets[lo]?.startMs ?? 0, granularity, timezone)} ~{" "}
            {bucketLabel(buckets[hi]?.startMs ?? 0, granularity, timezone)} ({zone}) ·{" "}
            {selectedCount.toLocaleString("ko-KR")}건
          </span>
        ) : null}
        {hasFilter ? (
          <span className="hist-filter">
            시간 범위 필터 적용 중: {timeRangeText(filters.from, filters.to, timezone)}
            <ShowInColumns />
            <button type="button" className="view-link" onClick={() => emitTimeRangeFilter(null, null)}>
              범위 해제
            </button>
          </span>
        ) : null}
      </div>
    </div>
  );
}

// --- category bars ----------------------------------------------------------

function CategoryBars({ bars, basis }: { bars: CategoryBar[]; basis: string }) {
  const { openCollection } = useAppRoute();
  const filters = useFilterStore((s) => s.filters);
  const listRef = useRef<HTMLDivElement | null>(null);
  const roving = useRovingTabindex(listRef, { orientation: "vertical", itemSelector: "button.hist-cat" });
  const total = bars.reduce((sum, bar) => sum + bar.count, 0);
  const max = Math.max(1, ...bars.map((b) => b.count));

  const activate = (bar: CategoryBar) => {
    if (bar.kind) {
      openCollection("artifacts", { kind: bar.kind });
    } else if (bar.artifactType) {
      const on = toggleTypeFilter(bar.artifactType);
      announce(on ? `유형 필터: ${bar.label}` : "유형 필터를 해제했습니다");
    } else if (bar.extension) {
      const on = toggleExtFilter(bar.extension);
      announce(on ? `확장자 필터: ${bar.label}` : "확장자 필터를 해제했습니다");
    }
  };

  return (
    <div className="view-pane hist-view">
      <div className="view-toolbar">
        <span className="view-count">
          {basis} · 합계 {total.toLocaleString("ko-KR")}건
        </span>
        {filters.types.length || filters.ext.length ? <ShowInColumns /> : null}
      </div>
      <div
        ref={listRef}
        className="hist-cats"
        role="group"
        aria-label="범주별 막대"
        {...roving.containerProps}
      >
        {bars.map((bar, index) => {
          const share = total ? Math.round((bar.count / total) * 1000) / 10 : 0;
          const pressed =
            (bar.artifactType !== undefined && filters.types.includes(bar.artifactType)) ||
            (bar.extension !== undefined && filters.ext.includes(bar.extension));
          const action = bar.kind ? "노드 열기" : bar.artifactType || bar.extension ? "필터" : "";
          return (
            <button
              key={bar.id}
              type="button"
              className="hist-cat"
              aria-label={`${bar.label}: ${bar.count.toLocaleString("ko-KR")}건, ${share}%${action ? `, ${action}` : ""}`}
              aria-pressed={bar.kind ? undefined : pressed}
              disabled={!action}
              {...roving.getItemProps(index)}
              onClick={() => activate(bar)}
            >
              <span className="hist-cat-label">{bar.label}</span>
              <span className="hist-cat-track" aria-hidden="true">
                <span className="hist-cat-fill" style={{ width: `${(bar.count / max) * 100}%` }} />
              </span>
              <span className="hist-cat-count">{bar.count.toLocaleString("ko-KR")}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

function ArtifactHistogram({ runId, kind }: { runId: string; kind?: string }) {
  const tree = useQuery({
    queryKey: ["run-tree", runId],
    queryFn: () => getRunTree(runId),
    retry: false,
  });
  const bars = useMemo(() => barsFromTree(tree.data, kind), [tree.data, kind]);
  if (tree.isPending) return <LoadingCard label="아티팩트 건수를 불러오는 중…" />;
  if (tree.error) {
    return (
      <ErrorState
        message={`아티팩트 건수를 불러오지 못했습니다. ${errorText(tree.error)}`}
        onRetry={() => void tree.refetch()}
      />
    );
  }
  if (bars.length === 0) {
    return (
      <EmptyState
        title="막대로 표시할 아티팩트 유형이 없습니다."
        hint="이 노드의 산출물에 유형별 건수가 없습니다. 열 보기에서 행을 확인하세요."
      />
    );
  }
  const categoryBars = (
    <CategoryBars bars={bars} basis={kind ? "아티팩트 유형별 건수" : "아티팩트 종류별 건수"} />
  );
  // The whole-run kind bars can be saved as a baseline and compared (AXIOM E3).
  return kind ? (
    categoryBars
  ) : (
    <BaselineHistogram key={runId} runId={runId}>
      {categoryBars}
    </BaselineHistogram>
  );
}

const ALL_ROWS = (_row: GridRow) => true;
/** Rows read for the files/docs/search bars (the bars say they are a sample). */
export const HISTOGRAM_ROW_LIMIT = 5_000;

function RowHistogram() {
  const route = useRoute();
  const { cq, rows } = useViewRows({ predicate: ALL_ROWS, textFilter: true });
  const capped = useAutoLoad(cq, true, HISTOGRAM_ROW_LIMIT);
  const bars = useMemo(() => barsFromRows(rows, route.collection.id), [rows, route.collection.id]);
  if (cq.error && cq.loadedCount === 0) {
    return <ErrorState message={`행을 불러오지 못했습니다. ${errorText(cq.error)}`} onRetry={cq.refetch} />;
  }
  if (cq.isLoading) return <LoadingCard label="건수를 계산하는 중…" />;
  if (bars.length === 0) {
    if (cq.error) {
      return (
        <ErrorState message={`행을 더 불러오지 못했습니다. ${errorText(cq.error)}`} onRetry={cq.refetch} />
      );
    }
    if (cq.isFetching || (cq.canLoadMore && !capped)) return <LoadingCard label="건수를 계산하는 중…" />;
    return (
      <EmptyState
        title={
          capped
            ? `불러온 ${cq.loadedCount.toLocaleString("ko-KR")}행에는 막대로 표시할 행이 없습니다.`
            : "막대로 표시할 행이 없습니다."
        }
        hint="필터를 조정하거나 다른 노드를 여세요."
      />
    );
  }
  const what = route.collection.id === "files" ? "확장자별" : "유형별";
  const basis =
    capped || cq.canLoadMore
      ? `${what} 건수 (불러온 행 ${cq.loadedCount.toLocaleString("ko-KR")}개 기준)`
      : `${what} 건수`;
  return <CategoryBars bars={bars} basis={basis} />;
}

export function HistogramView() {
  const route = useRoute();
  if (!route.runId) return <EmptyState title="열린 케이스가 없습니다." />;
  if (route.collection.id === "timeline") return <TimelineHistogram runId={route.runId} />;
  if (route.collection.id === "artifacts")
    return <ArtifactHistogram runId={route.runId} kind={route.collection.kind} />;
  return <RowHistogram />;
}
