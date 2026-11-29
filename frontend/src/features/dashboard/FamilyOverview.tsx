/**
 * 계열 개요 (craft-study S1, small multiples — the structure of a per-service log overview, in
 * Rapid's words and tokens): one line per artifact family with its timeline event count, a mini
 * bar per day on the case's common date axis, its verdict glyph counts, the busiest bucket with a
 * three-row preview, and 이 계열만 / 타임라인에서 보기. Families with no result fold into one line.
 * Data: `GET …/timeline-histogram?group=kind` (read-only), the run tree (names, empty families),
 * the review map (verdicts) and, per opened preview, `GET …/timeline?from&to` (read-only).
 */

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, useEffect, useId, useState } from "react";
import type { ReviewMapMark } from "../../api/caseDb";
import { api } from "../../api/client";
import type { RunTree } from "../../api/runs";
import { VERDICT_META, VerdictShape } from "../../components/VerdictGlyph";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatTimeRange, formatTimestamp, zoneShort } from "../../utils/time";
import { fetchTimelineHistogram } from "../views/HistogramView";
import { FAMILY_VERDICTS, type FamilyRow, familyOverview, inFamily } from "./familyModel";

const n = (value: number) => value.toLocaleString("ko-KR");
/** Timeline events read for one preview: the busiest bucket may hold other families' events too. */
const PREVIEW_SCAN = 200;
const PREVIEW_ROWS = 3;

interface TimelineEvent {
  timestamp?: string;
  summary?: string;
  source?: string;
  event_type?: string;
  details?: Record<string, unknown>;
}

/**
 * The inclusive `to` of `[…, endMs)` for the listing APIs: the last whole second (`…:59Z`, which
 * the server reads as covering that entire second) when the end sits on a second, else the last
 * millisecond — an event at 14:59:59.9995 belongs to a bucket ending at 15:00.
 */
export function inclusiveTo(endMs: number): string {
  return endMs % 1000 === 0
    ? `${new Date(endMs - 1000).toISOString().slice(0, 19)}Z`
    : new Date(endMs - 1).toISOString();
}

function FamilyPreview({ runId, row, other }: { runId: string; row: FamilyRow; other: ReadonlySet<string> }) {
  const { timezone } = useTimezone();
  const busiest = row.busiest;
  const preview = useQuery({
    queryKey: ["family-preview", runId, row.key, busiest?.startMs],
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({
        from: new Date(busiest?.startMs ?? 0).toISOString(),
        to: inclusiveTo(busiest?.endMs ?? 1000),
        limit: String(PREVIEW_SCAN),
      });
      return api<{ events?: TimelineEvent[] }>(
        `/api/runs/${encodeURIComponent(runId)}/timeline?${params.toString()}`,
        { signal },
      );
    },
    enabled: busiest !== null,
    staleTime: 60_000,
    retry: false,
  });
  if (preview.isPending) return <p className="dash-note">미리보기를 불러오는 중…</p>;
  if (preview.isError)
    return <p className="dash-note">미리보기를 불러오지 못했습니다: {preview.error.message}</p>;
  const events = (preview.data.events ?? []).filter((event) => inFamily(event, row.key, other));
  if (!events.length)
    return <p className="dash-note">이 구간의 앞 {PREVIEW_SCAN}건에는 이 계열 이벤트가 없습니다.</p>;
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

export function FamilyOverview({
  runId,
  completed,
  events,
  tree,
  review,
  reviewFailed,
}: {
  runId: string;
  completed: boolean;
  /** The run's timeline event count (summary); 0 = nothing to draw, undefined = unknown yet. */
  events: number | undefined;
  tree: RunTree | undefined;
  /** The run's review-map marks (undefined while loading); `truncated`: counts are lower bounds. */
  review: { marks: readonly ReviewMapMark[]; truncated: boolean } | undefined;
  reviewFailed: boolean;
}) {
  const enabled = completed && Boolean(events);
  const headingId = useId();
  const { route, navigate } = useRoute();
  const { timezone } = useTimezone();
  // The same request as 날짜별 활동 above (its buckets are the same; only the keys differ).
  const histogram = useQuery({
    queryKey: ["timeline-histogram", runId, "kind"],
    queryFn: ({ signal }) => fetchTimelineHistogram(runId, signal, undefined, "kind"),
    enabled,
    staleTime: 60_000,
    retry: false,
  });
  // No console consumer reads the default response's per-bucket keys (the 시간 개요 띠 and the
  // 히스토그램 view use the buckets only), and its buckets are these: seed it, so opening the
  // timeline after 접수 does not aggregate the whole timeline again.
  const queryClient = useQueryClient();
  useEffect(() => {
    const defaultKey = ["timeline-histogram", runId];
    if (histogram.data && queryClient.getQueryData(defaultKey) === undefined)
      queryClient.setQueryData(defaultKey, histogram.data);
  }, [histogram.data, queryClient, runId]);
  const overview = familyOverview(histogram.data, timezone, tree, review?.marks);
  // Families with records but no timed event are known only once the histogram answered (or the
  // run has no timed event at all); until then every family would look untimed.
  const untimed = histogram.isSuccess || events === 0 ? overview.untimed : [];
  // The largest family's preview starts open; the others load when opened.
  const [opened, setOpened] = useState<ReadonlySet<string> | null>(null);
  const open = opened ?? new Set(overview.rows.slice(0, 1).map((row) => row.key));
  const zone = zoneShort(timezone, new Date(overview.axis[0]?.startMs ?? Date.now()));
  const tz = route.tz ? { tz: route.tz } : {};
  const unitWord = overview.unit === "day" ? "날" : overview.unit === "month" ? "달" : "구간";
  // The timeline link ends on the bucket's last millisecond, like 날짜별 활동's and the 시간 개요
  // 띠's own bounds (which read `to` as an exact instant).
  const openTimeline = (fromMs: number, toMs: number) =>
    navigate({
      runId,
      collection: "timeline",
      from: new Date(fromMs).toISOString(),
      to: new Date(toMs - 1).toISOString(),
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
    const first = overview.axis[0];
    const last = overview.axis[overview.axis.length - 1];
    body = (
      <>
        {/* The common axis, in the bars' column: first and last day of the case. */}
        <div className="dash-family-head dash-family-axis" aria-hidden="true">
          <span />
          <span />
          <span className="dash-family-axis-labels">
            <span>{first?.label}</span>
            <span>{last?.label}</span>
          </span>
        </div>
        <ol className="dash-family-list">
          {overview.rows.map((row) => {
            const max = Math.max(1, ...row.bars);
            const peak = overview.axis[row.peak];
            const isOpen = open.has(row.key);
            const previewId = `${headingId}-${row.key}`;
            const verdicts = FAMILY_VERDICTS.filter((verdict) => row.verdicts[verdict] > 0);
            return (
              <li key={row.key} className="dash-family" data-testid="dash-family">
                <div className="dash-family-head">
                  <span className="dash-family-name">{row.label}</span>
                  <span className="dash-family-count">{n(row.count)}건</span>
                  <span
                    className="dash-family-bars"
                    role="img"
                    aria-label={`${unitWord}별 이벤트, 가장 많은 ${unitWord} ${peak?.label ?? ""} ${n(row.bars[row.peak] ?? 0)}건`}
                  >
                    {row.bars.map((value, index) => (
                      <span
                        // biome-ignore lint/suspicious/noArrayIndexKey: one bar per axis slot, in axis order
                        key={index}
                        className="dash-family-bar"
                        data-peak={index === row.peak && value > 0 ? "true" : undefined}
                        style={{ blockSize: `${value ? Math.max(8, (value / max) * 100) : 0}%` }}
                      />
                    ))}
                  </span>
                  <span className="dash-family-verdicts">
                    {!review ? (
                      <span className="dash-family-none">
                        {reviewFailed ? "판정 수를 읽지 못함" : "판정 읽는 중…"}
                      </span>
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
                          {n(row.verdicts[verdict])}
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
                      className="button ghost"
                      disabled={!row.open}
                      title={row.open ? undefined : "트리에 따로 없는 계열이라 목록으로 열 수 없습니다"}
                      aria-label={`${row.label}만 보기`}
                      onClick={() => row.open && navigate({ runId, ...row.open, ...tz })}
                    >
                      이 계열만
                    </button>
                    <button
                      type="button"
                      className="button ghost"
                      disabled={!peak}
                      title={peak ? `가장 많은 ${unitWord} ${peak.label}` : undefined}
                      aria-label={`${row.label} 가장 많은 ${unitWord} ${peak?.label ?? ""} 타임라인에서 보기`}
                      onClick={() => peak && openTimeline(peak.startMs, peak.endMs)}
                    >
                      타임라인에서 보기
                    </button>
                  </span>
                </div>
                {row.busiest ? (
                  <button
                    type="button"
                    className="dash-family-busiest"
                    aria-expanded={isOpen}
                    aria-controls={isOpen ? previewId : undefined}
                    onClick={() => {
                      const next = new Set(open);
                      if (isOpen) next.delete(row.key);
                      else next.add(row.key);
                      setOpened(next);
                    }}
                  >
                    가장 붐빈 시각 {formatTimeRange(row.busiest.startMs, row.busiest.endMs - 1, timezone)} ·{" "}
                    {n(row.busiest.count)}건 {isOpen ? "▾" : "▸"}
                  </button>
                ) : null}
                {isOpen && row.busiest ? (
                  <div id={previewId}>
                    <FamilyPreview runId={runId} row={row} other={overview.other} />
                  </div>
                ) : null}
              </li>
            );
          })}
        </ol>
      </>
    );
  }
  return (
    <section className="dash-families" aria-labelledby={headingId} data-testid="dash-families">
      <h2 id={headingId}>
        계열 개요 <span className="dash-section-meta">타임라인 이벤트 · {zone} 기준</span>
      </h2>
      {body}
      {/* From the run tree, apart from the chart: a run with no timed event still lists them. */}
      {completed && (overview.empty.length || untimed.length) ? (
        <details className="dash-family-empty">
          <summary>
            {overview.empty.length ? `결과 없는 계열 ${n(overview.empty.length)}` : ""}
            {overview.empty.length && untimed.length ? " · " : ""}
            {untimed.length ? `시각 이벤트 없는 계열 ${n(untimed.length)}` : ""}
          </summary>
          {overview.empty.length ? <p>결과 없음: {overview.empty.join(", ")}</p> : null}
          {untimed.length ? <p>시각 이벤트 없음: {untimed.join(", ")}</p> : null}
        </details>
      ) : null}
    </section>
  );
}
