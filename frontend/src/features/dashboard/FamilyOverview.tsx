/**
 * 계열 개요 (craft-study S1, small multiples — the structure of a per-service log overview, in
 * Rapid's words and tokens): one line per artifact family with its timeline event count, a mini
 * bar per day on the case's common date axis (merged spans when the column is too narrow for one
 * bar per day), its verdict glyph counts, the busiest bucket with a three-row preview, and 이 계열만
 * / 타임라인에서 보기 (that family's events in the span). Families with no result fold into one line.
 * Data: `GET …/timeline-histogram?group=kind` (read-only), the run tree (names, empty families),
 * the review map (verdicts) and, per opened preview, `GET …/timeline?from&to` (read-only).
 */

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, useCallback, useEffect, useId, useState } from "react";
import type { ReviewMapMark } from "../../api/caseDb";
import { api } from "../../api/client";
import type { RunTree } from "../../api/runs";
import { VERDICT_META, VerdictShape } from "../../components/VerdictGlyph";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatTimeRange, formatTimestamp, zoneShort } from "../../utils/time";
import { fetchTimelineHistogram } from "../views/HistogramView";
import { FAMILY_VERDICTS, type FamilyRow, familyOverview, fitBars, OTHER_FAMILY } from "./familyModel";

/** One bar is at least 2 px with a 1 px gap. */
const BAR_PITCH = 3;
/** The server's `family=` limit (row_conditions.MAX_FAMILIES). */
const MAX_FAMILIES = 512;

const n = (value: number) => value.toLocaleString("ko-KR");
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

/** The first three events of the family in its busiest bucket (`family=`, record order). */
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
  /** The run's timeline event count (summary); 0 = nothing to draw, undefined = unknown yet. */
  events: number | undefined;
  tree: RunTree | undefined;
  /** The run's review-map marks (undefined while loading); `truncated`: counts are lower bounds. */
  review: { marks: readonly ReviewMapMark[]; truncated: boolean } | undefined;
  reviewFailed: boolean;
  /**
   * "결과 없는 계열": the evidence tree's empty families (`emptyFamilies` of its model, the set its
   * "결과 없는 계열 n개" toggle counts); undefined / empty while the tree is not settled.
   */
  empty?: readonly string[];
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
  // How many bars the bars column holds (measured on the first row's bars: every row lays its
  // columns out alike); until measured (and without ResizeObserver) one bar per axis slot.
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
  // The largest family's preview starts open; the others load when opened.
  const [opened, setOpened] = useState<ReadonlySet<string> | null>(null);
  const open = opened ?? new Set(overview.rows.slice(0, 1).map((row) => row.key));
  const zone = zoneShort(timezone, new Date(overview.axis[0]?.startMs ?? Date.now()));
  const tz = route.tz ? { tz: route.tz } : {};
  const unitWord =
    fitted.merged || overview.unit === "range" ? "구간" : overview.unit === "day" ? "날" : "달";
  // That family's events in the span (`family=`: 기타 계열 = the families folded into it). The link
  // ends on the span's last millisecond, like 날짜별 활동's and the 시간 개요 띠's own bounds (which
  // read `to` as an exact instant).
  const familyKeys = (row: FamilyRow) => (row.key === OTHER_FAMILY ? [...overview.other] : [row.key]);
  const openTimeline = (row: FamilyRow, fromMs: number, toMs: number) =>
    navigate({
      runId,
      collection: "timeline",
      from: new Date(fromMs).toISOString(),
      to: new Date(toMs - 1).toISOString(),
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
        {/* The common axis, in the bars' column: first and last span of the case. */}
        <div className="dash-family-head dash-family-axis" aria-hidden="true">
          <span />
          <span />
          <span className="dash-family-axis-labels">
            <span>{first?.label}</span>
            <span>{last?.label}</span>
          </span>
        </div>
        <ol className="dash-family-list">
          {fitted.rows.map((row, index) => {
            const max = Math.max(1, ...row.bars);
            const peak = fitted.axis[row.peak];
            const isOpen = open.has(row.key);
            const previewId = `${headingId}-${row.key}`;
            const verdicts = FAMILY_VERDICTS.filter((verdict) => row.verdicts[verdict] > 0);
            const keys = familyKeys(row).length;
            // Why 타임라인에서 보기 cannot carry this family (기타 계열 without / past the server's list).
            const linkOff = !keys
              ? "접힌 계열 목록이 없어 열 수 없습니다"
              : keys > MAX_FAMILIES
                ? `접힌 계열이 ${n(keys)}개라 한 번에 열 수 없습니다`
                : null;
            return (
              <li key={row.key} className="dash-family" data-testid="dash-family">
                <div className="dash-family-head">
                  <span className="dash-family-name">{row.label}</span>
                  <span className="dash-family-count">{n(row.count)}건</span>
                  <span
                    className="dash-family-bars"
                    ref={index === 0 ? measure : undefined}
                    role="img"
                    aria-label={`${unitWord}별 이벤트, 가장 많은 ${unitWord} ${peak?.label ?? ""} ${n(row.bars[row.peak] ?? 0)}건`}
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
                      disabled={!peak || linkOff !== null}
                      title={
                        linkOff ??
                        (peak ? `가장 많은 ${unitWord} ${peak.label}의 ${row.label} 이벤트` : undefined)
                      }
                      aria-label={`${row.label} 가장 많은 ${unitWord} ${peak?.label ?? ""} 이벤트를 타임라인에서 보기`}
                      onClick={() => peak && !linkOff && openTimeline(row, peak.startMs, peak.endMs)}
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
                    <FamilyPreview runId={runId} row={row} keys={familyKeys(row)} />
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
        계열 개요{" "}
        <span className="dash-section-meta">
          타임라인 이벤트 · {zone} 기준 · 막대 높이는 계열마다 그 계열의 가장 많은 {unitWord} 기준
        </span>
      </h2>
      {body}
      {/* From the run tree, apart from the chart: a run with no timed event still lists them. The
          empty families are the tree's own (its toggle "결과 없는 계열 n개" counts the same). */}
      {completed && (empty.length || untimed.length) ? (
        <details className="dash-family-empty">
          <summary>
            {empty.length ? `결과 없는 계열 ${n(empty.length)}개` : ""}
            {empty.length && untimed.length ? " · " : ""}
            {untimed.length ? `시각 이벤트 없는 계열 ${n(untimed.length)}개` : ""}
          </summary>
          {empty.length ? <p>결과 없음: {empty.join(", ")}</p> : null}
          {untimed.length ? <p>시각 이벤트 없음: {untimed.join(", ")}</p> : null}
        </details>
      ) : null}
    </section>
  );
}
