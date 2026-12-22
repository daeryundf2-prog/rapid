/**
 * WHY: The chart and its timeline pivots must count the same artifact events. The histogram groups
 * instants by family; the tree supplies family names and empty families, and the review map supplies verdicts.
 */

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, type Ref, useCallback, useEffect, useId, useState } from "react";
import type { ReviewMapMark } from "../../api/caseDb";
import { api } from "../../api/client";
import type { RunTree } from "../../api/runs";
import { VERDICT_META, VerdictShape } from "../../components/VerdictGlyph";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatTimeRange, formatTimestamp, zoneShort } from "../../utils/time";
import { formatCount } from "../grid/gridUtils";
import { fetchTimelineHistogram } from "../views/HistogramView";
import { FAMILY_VERDICTS, type FamilyRow, familyOverview, fitBars, OTHER_FAMILY } from "./familyModel";
import { type ActivityBar, inclusiveTo } from "./overviewModel";

const BAR_PITCH = 3;
/** WHY: The timeline artifact-family filter accepts at most `row_conditions.MAX_FAMILIES` keys. */
const MAX_FAMILIES = 512;

const PREVIEW_ROWS = 3;

/** WHY: Truncated review maps lack some verdicts, so their counts are lower bounds. */
interface FamilyReview {
  marks: readonly ReviewMapMark[];
  truncated: boolean;
}

interface TimelineEvent {
  timestamp?: string;
  summary?: string;
  source?: string;
  event_type?: string;
  details?: Record<string, unknown>;
}

function FamilyPreview({ runId, row, keys }: { runId: string; row: FamilyRow; keys: readonly string[] }) {
  const { timezone } = useTimezone();
  const busiest = row.busiest;
  const preview = useQuery({
    queryKey: ["family-preview", runId, row.key, busiest?.startMs, keys.join()],
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({
        from: new Date(busiest?.startMs ?? 0).toISOString(),
        to: inclusiveTo(busiest?.endMs ?? 1000),
        limit: String(PREVIEW_ROWS),
      });
      for (const key of keys) params.append("family", key);
      return api<{ events?: TimelineEvent[] }>(
        `/api/runs/${encodeURIComponent(runId)}/timeline?${params.toString()}`,
        { signal },
      );
    },
    enabled: busiest !== null && keys.length > 0 && keys.length <= MAX_FAMILIES,
    staleTime: 60_000,
    retry: false,
  });
  if (!keys.length || keys.length > MAX_FAMILIES)
    return <p className="dash-note">접힌 계열 목록이 없거나 너무 많아 미리보기를 열 수 없습니다.</p>;
  if (preview.isPending) return <p className="dash-note">미리보기를 불러오는 중…</p>;
  if (preview.isError)
    return <p className="dash-note">미리보기를 불러오지 못했습니다: {preview.error.message}</p>;
  const events = preview.data.events ?? [];
  if (!events.length) return <p className="dash-note">이 구간에서 이 계열 이벤트를 찾지 못했습니다.</p>;
  return (
    <ol className="dash-family-preview">
      {events.slice(0, PREVIEW_ROWS).map((event, index) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: a fixed, read-only list of at most three rows; two events can share a time
        <li key={`${event.timestamp ?? ""}-${index}`}>
          <time className="mono" dateTime={event.timestamp}>
            {formatTimestamp(event.timestamp, timezone)}
          </time>
          <span className="dash-family-summary">
            {(event.summary ?? event.event_type ?? "").replace(/^Artifact event:\s*/i, "")}
          </span>
        </li>
      ))}
    </ol>
  );
}

/** One family of the overview: its bars on the shared date axis, verdicts, pivots and preview. */
function FamilyItem({
  runId,
  row,
  peak,
  unitWord,
  keys,
  previewId,
  isOpen,
  onToggle,
  barsRef,
  review,
  reviewFailed,
  onOpenFamily,
  onOpenTimeline,
}: {
  runId: string;
  row: FamilyRow;
  /** The axis slot of the row's tallest bar. */
  peak: ActivityBar | undefined;
  unitWord: string;
  /** Artifact-family keys behind the row (several for the folded one). */
  keys: readonly string[];
  previewId: string;
  isOpen: boolean;
  onToggle: () => void;
  barsRef: Ref<HTMLSpanElement> | undefined;
  review: FamilyReview | undefined;
  reviewFailed: boolean;
  onOpenFamily: () => void;
  onOpenTimeline: (fromMs: number, toMs: number) => void;
}) {
  const { timezone } = useTimezone();
  const max = Math.max(1, ...row.bars);
  const verdicts = FAMILY_VERDICTS.filter((verdict) => row.verdicts[verdict] > 0);
  // WHY: A folded family can only open when its artifact keys are known and fit the server's filter limit.
  const linkOff = !keys.length
    ? "접힌 계열 목록이 없어 열 수 없습니다"
    : keys.length > MAX_FAMILIES
      ? `접힌 계열이 ${formatCount(keys.length)}개라 한 번에 열 수 없습니다`
      : null;
  return (
    <li className="dash-family" data-testid="dash-family">
      <div className="dash-family-head">
        <span className="dash-family-name">{row.label}</span>
        <span className="dash-family-count">{formatCount(row.count)}건</span>
        <span
          className="dash-family-bars"
          ref={barsRef}
          data-testid="family-overview.img.dash-family-bars"
          role="img"
          aria-label={`${unitWord}별 이벤트, 가장 많은 ${unitWord} ${peak?.label ?? ""} ${formatCount(row.bars[row.peak] ?? 0)}건`}
        >
          {row.bars.map((value, index) => (
            <span
              // biome-ignore lint/suspicious/noArrayIndexKey: one bar per axis slot, in axis order
              key={index}
              className="dash-family-bar"
              style={{ blockSize: `${value ? Math.max(8, (value / max) * 100) : 0}%` }}
            />
          ))}
        </span>
        <span className="dash-family-verdicts">
          {!review ? (
            <span className="dash-family-none">{reviewFailed ? "판정 수를 읽지 못함" : "판정 읽는 중…"}</span>
          ) : verdicts.length ? (
            verdicts.map((verdict) => (
              <span
                key={verdict}
                className="verdict"
                data-verdict={verdict}
                title={`${VERDICT_META[verdict].label} ${row.verdicts[verdict]}건${review.truncated ? " 이상 (판정 목록이 상한에서 잘림)" : ""}`}
              >
                <VerdictShape status={verdict} />
                <span className="visually-hidden">{VERDICT_META[verdict].label}</span>
                {formatCount(row.verdicts[verdict])}
                {review.truncated ? "+" : ""}
              </span>
            ))
          ) : (
            <span className="dash-family-none">{review.truncated ? "판정 0+" : "판정 없음"}</span>
          )}
        </span>
        <span className="dash-family-actions">
          <button
            type="button"
            data-testid="family-overview.button.open-family"
            className="button ghost"
            disabled={!row.open}
            title={row.open ? undefined : "트리에 따로 없는 계열이라 목록으로 열 수 없습니다"}
            aria-label={`${row.label}만 보기`}
            onClick={onOpenFamily}
          >
            이 계열만
          </button>
          <button
            type="button"
            data-testid="family-overview.button.open-peak-timeline"
            className="button ghost"
            disabled={!peak || linkOff !== null}
            title={
              linkOff ?? (peak ? `가장 많은 ${unitWord} ${peak.label}의 ${row.label} 이벤트` : undefined)
            }
            aria-label={`${row.label} 가장 많은 ${unitWord} ${peak?.label ?? ""} 이벤트를 타임라인에서 보기`}
            onClick={() => peak && !linkOff && onOpenTimeline(peak.startMs, peak.endMs)}
          >
            타임라인에서 보기
          </button>
        </span>
      </div>
      {row.busiest ? (
        <button
          type="button"
          data-testid="family-overview.button.dash-family-busiest"
          className="dash-family-busiest"
          aria-expanded={isOpen}
          aria-controls={isOpen ? previewId : undefined}
          onClick={onToggle}
        >
          가장 붐빈 시각 {formatTimeRange(row.busiest.startMs, row.busiest.endMs - 1, timezone)} ·{" "}
          {formatCount(row.busiest.count)}건 {isOpen ? "▾" : "▸"}
        </button>
      ) : null}
      {isOpen && row.busiest ? (
        <div id={previewId}>
          <FamilyPreview runId={runId} row={row} keys={keys} />
        </div>
      ) : null}
    </li>
  );
}

export function FamilyOverview({
  runId,
  completed,
  events,
  tree,
  review,
  reviewFailed,
  empty = [],
}: {
  runId: string;
  completed: boolean;
  events: number | undefined;
  tree: RunTree | undefined;
  review: FamilyReview | undefined;
  reviewFailed: boolean;
  /**
   * WHY: Use the evidence tree's `emptyFamilies` so the tree and overview agree on the count.
   */
  empty?: readonly string[];
}) {
  const enabled = completed && Boolean(events);
  const headingId = useId();
  const { route, navigate } = useRoute();
  const { timezone } = useTimezone();
  // WHY: Reusing the intake histogram makes the bars count the same timestamp population as their pivots.
  const histogram = useQuery({
    queryKey: ["timeline-histogram", runId, "kind", "instants"],
    queryFn: ({ signal }) => fetchTimelineHistogram(runId, signal, undefined, "kind", true),
    enabled,
    staleTime: 60_000,
    retry: false,
  });
  // WHY: The default histogram also counts timestamps with unknown zones; reuse these buckets only when none were excluded.
  const queryClient = useQueryClient();
  useEffect(() => {
    const defaultKey = ["timeline-histogram", runId];
    if (
      histogram.data?.zone_undetermined_events === 0 &&
      queryClient.getQueryData(defaultKey) === undefined
    ) {
      queryClient.setQueryData(defaultKey, histogram.data);
    }
  }, [histogram.data, queryClient, runId]);
  const overview = familyOverview(histogram.data, timezone, tree, review?.marks);
  const undetermined = histogram.data?.zone_undetermined_events ?? 0;
  // WHY: A family is untimed only if it has source records but no instant; a pending histogram cannot establish that.
  const untimed = histogram.isSuccess || events === 0 ? overview.untimed : [];
  const [slots, setSlots] = useState<number | null>(null);
  const measure = useCallback((node: HTMLElement | null) => {
    if (!node || typeof ResizeObserver === "undefined") return;
    const report = () => setSlots(Math.max(1, Math.floor((node.clientWidth + 1) / BAR_PITCH)));
    report();
    const observer = new ResizeObserver(report);
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  const fitted =
    slots === null
      ? { merged: false, axis: overview.axis, rows: overview.rows }
      : fitBars(overview, slots, timezone);
  const [opened, setOpened] = useState<ReadonlySet<string> | null>(null);
  const open = opened ?? new Set(overview.rows.slice(0, 1).map((row) => row.key));
  const zone = zoneShort(timezone, new Date(overview.axis[0]?.startMs ?? Date.now()));
  const tz = route.tz ? { tz: route.tz } : {};
  const unitWord =
    fitted.merged || overview.unit === "range" ? "구간" : overview.unit === "day" ? "날" : "달";
  // WHY: Preserve fractional timestamps in the preview span's final second when opening the timeline.
  const familyKeys = (row: FamilyRow) => (row.key === OTHER_FAMILY ? [...overview.other] : [row.key]);
  const openTimeline = (row: FamilyRow, fromMs: number, toMs: number) =>
    navigate({
      runId,
      collection: "timeline",
      from: new Date(fromMs).toISOString(),
      to: inclusiveTo(toMs),
      family: familyKeys(row),
      ...tz,
    });

  let body: ReactNode;
  if (!completed) body = <p className="dash-note">처리가 끝나면 계열별 활동을 보여 줍니다.</p>;
  else if (events === 0) body = <p className="dash-note">시각이 있는 이벤트가 없습니다.</p>;
  else if (events === undefined || histogram.isPending)
    body = <p className="dash-note">계열별 활동을 불러오는 중입니다…</p>;
  else if (histogram.isError)
    body = <p className="error-banner">계열별 활동을 불러오지 못했습니다: {histogram.error.message}</p>;
  else if (!overview.rows.length) body = <p className="dash-note">시각이 있는 이벤트가 없습니다.</p>;
  else {
    const first = fitted.axis[0];
    const last = fitted.axis[fitted.axis.length - 1];
    body = (
      <>
        <div className="dash-family-head dash-family-axis" aria-hidden="true">
          <span />
          <span />
          <span className="dash-family-axis-labels">
            <span>{first?.label}</span>
            <span>{last?.label}</span>
          </span>
        </div>
        <ol className="dash-family-list">
          {fitted.rows.map((row, index) => (
            <FamilyItem
              key={row.key}
              runId={runId}
              row={row}
              peak={fitted.axis[row.peak]}
              unitWord={unitWord}
              keys={familyKeys(row)}
              previewId={`${headingId}-${row.key}`}
              isOpen={open.has(row.key)}
              onToggle={() => {
                const next = new Set(open);
                if (next.has(row.key)) next.delete(row.key);
                else next.add(row.key);
                setOpened(next);
              }}
              barsRef={index === 0 ? measure : undefined}
              review={review}
              reviewFailed={reviewFailed}
              onOpenFamily={() => row.open && navigate({ runId, ...row.open, ...tz })}
              onOpenTimeline={(fromMs, toMs) => openTimeline(row, fromMs, toMs)}
            />
          ))}
        </ol>
      </>
    );
  }
  return (
    <section className="dash-families" aria-labelledby={headingId} data-testid="dash-families">
      <h2 id={headingId}>
        계열 개요{" "}
        <span className="dash-section-meta">
          타임라인 이벤트 · {zone} 기준 · 막대 높이는 계열마다 그 계열의 가장 많은 {unitWord} 기준
        </span>
      </h2>
      {body}
      {undetermined ? (
        <p className="dash-note">
          시간대가 정해지지 않은 현지 시각 {formatCount(undetermined)}건은 계열 막대와 시간 범위에서
          제외됩니다.
        </p>
      ) : null}
      {/* WHY: The evidence tree still has families to report when the histogram has no timed events. */}
      {completed && (empty.length || untimed.length) ? (
        <details className="dash-family-empty">
          <summary>
            {empty.length ? `결과 없는 계열 ${formatCount(empty.length)}개` : ""}
            {empty.length && untimed.length ? " · " : ""}
            {untimed.length ? `시각 이벤트 없는 계열 ${formatCount(untimed.length)}개` : ""}
          </summary>
          {empty.length ? <p>결과 없음: {empty.join(", ")}</p> : null}
          {untimed.length ? <p>시각 이벤트 없음: {untimed.join(", ")}</p> : null}
        </details>
      ) : null}
    </section>
  );
}
