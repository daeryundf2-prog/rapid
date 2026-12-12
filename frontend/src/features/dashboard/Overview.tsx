/**
 * Top of the 접수 dashboard (design overhaul F6/F7/F9): statuses with their subject, 먼저 할 일,
 * the case's key numbers (each naming what it counts) and activity by date. Data shaping lives
 * in ./overview.ts; this file only renders and routes.
 */

import { useQuery } from "@tanstack/react-query";
import { type ReactNode, useId, useState } from "react";
import type { ReviewCounts } from "../../api/caseDb";
import type { CaseDetail } from "../../api/cases";
import type { BriefingLine, BriefingRoute, BriefingSeverity } from "../../api/dashboard";
import { normalizeRunStatus } from "../../api/runs";
import { CommandButton } from "../../commands/CommandButton";
import { StatusBadge } from "../../components/Badge";
import type { ReviewStatus } from "../../contracts/collection";
import { Icon, type IconName } from "../../icons";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatTimestamp, zoneShort } from "../../utils/time";
import { useRehash } from "../case/IntegritySeal";
import type { Seal } from "../case/integrity";
import { ReasonButton } from "../case/ReasonButton";
import { type TreeModelNode, UNKNOWN_COUNT } from "../tree/model";
import { fetchTimelineHistogram } from "../views/HistogramView";
import {
  activityBars,
  activityList,
  inclusiveTo,
  type QuestionCard,
  type TodoItem,
  todoNoneSentence,
  todoRehashTargets,
  verdictCount,
} from "./overviewModel";
import type { RunDetail } from "./useDashboardData";

const n = (value: number) => value.toLocaleString("ko-KR");

// --- 상태 (F9) -------------------------------------------------------------------

// WHY: every status names its subject; a finished run without errors answers no evidence question, so only 처리 오류 n (n > 0), a running or failed state, and 사건 show.
export function DashStatus({ run, caseDetail }: { run: RunDetail; caseDetail: CaseDetail | undefined }) {
  const errors = run.progress?.error_count ?? 0;
  const showStatus = normalizeRunStatus(run.status) !== "completed";
  if (!showStatus && errors <= 0 && !caseDetail) return null;
  return (
    <dl className="dash-status" data-testid="dash-status">
      {showStatus ? (
        <div>
          <dt>처리</dt>
          <dd>
            <StatusBadge status={String(run.status)} />
          </dd>
        </div>
      ) : null}
      {errors > 0 ? (
        <div>
          <dt>처리 오류</dt>
          <dd className="num">{n(errors)}</dd>
        </div>
      ) : null}
      {caseDetail ? (
        <div>
          <dt>사건</dt>
          <dd>{caseDetail.status === "closed" ? "종결" : "진행 중"}</dd>
        </div>
      ) : null}
    </dl>
  );
}

const BRIEFING_ICON: Record<BriefingSeverity, IconName> = {
  경고: "error",
  주의: "alert",
  정보: "info",
  정상: "check",
};

// WHY: counts evidence rows the run already flagged (dashboard.py build_run_briefing), no new parsing.
export function Briefing({
  lines,
  ready,
  onOpen,
}: {
  lines: BriefingLine[];
  // WHY: ready = the run finished and the briefing evidence query settled (empty is genuine).
  ready: boolean;
  onOpen: (route: BriefingRoute) => void;
}) {
  const headingId = useId();
  return (
    <section className="dash-briefing" aria-labelledby={headingId} data-testid="dash-briefing">
      <h2 id={headingId}>브리핑</h2>
      {!ready ? (
        <p className="dash-note">처리가 끝나면 브리핑이 표시됩니다.</p>
      ) : lines.length ? (
        <ul className="dash-briefing-list">
          {lines.map((line) => (
            <li
              key={`${line.severity}:${line.text}`}
              className="dash-briefing-item"
              data-severity={line.severity}
            >
              <span className="dash-briefing-chip" data-severity={line.severity}>
                <Icon name={BRIEFING_ICON[line.severity]} size={14} />
                {line.severity}
              </span>
              {line.route ? (
                <button type="button" className="dash-briefing-text" onClick={() => onOpen(line.route!)}>
                  {line.text}
                </button>
              ) : (
                <span className="dash-briefing-text">{line.text}</span>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="dash-note">눈에 띄는 항목이 없습니다</p>
      )}
    </section>
  );
}

// --- 먼저 할 일 (F7) -------------------------------------------------------------

const TODO_ICON: Record<TodoItem["severity"], IconName> = { danger: "error", warn: "alert", info: "flag" };

export function TodoList({
  items,
  ready,
  waiting,
  completed,
  seal,
  caseId,
  onAction,
}: {
  items: TodoItem[];
  /** Every input is known: an empty list really means nothing to do. */
  ready: boolean;
  /** The run is still processing (counts come later). */
  waiting: boolean;
  /** The run finished completely (cancelled / failed runs count no indicators or marks). */
  completed: boolean;
  seal: Seal | null;
  caseId: string | null;
  onAction: (item: TodoItem) => void;
}) {
  const headingId = useId();
  const rehash = useRehash(caseId ?? "");
  const targets = todoRehashTargets(seal);
  const act = (item: TodoItem) => {
    if (item.id === "hash" && caseId && targets.length) rehash.mutate(targets);
    else onAction(item);
  };
  return (
    <section className="dash-todo" aria-labelledby={headingId} data-testid="dash-todo">
      <h2 id={headingId}>먼저 할 일</h2>
      {items.length ? (
        <ul className="dash-todo-list">
          {items.map((item) => (
            <li key={item.id} className="dash-todo-item" data-severity={item.severity}>
              <Icon name={TODO_ICON[item.severity]} size={16} className="dash-todo-icon" />
              <span className="dash-todo-text">{item.text}</span>
              <ReasonButton
                className="button"
                reason={item.id === "hash" && rehash.isPending ? "요청 중입니다" : undefined}
                onClick={() => act(item)}
              >
                {item.action}
              </ReasonButton>
            </li>
          ))}
        </ul>
      ) : null}
      {waiting ? (
        <p className="dash-note">처리가 끝나면 처리 문제, 지표 후보, 판정을 세어 할 일을 보여 줍니다.</p>
      ) : !items.length ? (
        <p className="dash-todo-none">
          {ready ? todoNoneSentence(seal, completed) : "할 일을 확인하는 중입니다…"}
        </p>
      ) : null}
    </section>
  );
}

// --- 사건 개요 (F6) --------------------------------------------------------------

const MARK_ROWS: ReadonlyArray<{ status: ReviewStatus; label: string }> = [
  { status: "relevant", label: "관련 있음" },
  { status: "needs-review", label: "재검토" },
  { status: "excluded", label: "제외" },
];

export function OverviewFigures({
  run,
  cards,
  events,
  empty,
  review,
  error,
  onOpenNode,
  onOpenReview,
  onOpenProcess,
}: {
  run: RunDetail;
  cards: QuestionCard[] | undefined;
  events: number | undefined;
  /** Completed but nothing collected. */
  empty: boolean;
  review: ReviewCounts | undefined;
  error: string | null;
  onOpenNode: (node: TreeModelNode) => void;
  onOpenReview: (status?: ReviewStatus) => void;
  onOpenProcess: () => void;
}) {
  const headingId = useId();
  const { openCollection } = useRoute();
  const status = normalizeRunStatus(run.status);
  const failed = status === "failed" || status === "cancelled" || status === "interrupted";
  const active = status === "queued" || status === "running";
  const { histogram, activity, openRange, clock } = useActivity(
    run.run_id ?? "",
    !failed && !active && Boolean(events),
  );
  const verdicts = verdictCount(review);
  let body: ReactNode;
  if (failed) {
    const reason = run.progress?.error?.message || run.error;
    body = (
      <div className="dash-state" data-testid="overview-failed">
        <p className="dash-state-title">
          {status === "failed"
            ? "처리가 실패했습니다"
            : status === "cancelled"
              ? "처리를 취소했습니다"
              : "처리가 중단되었습니다"}
        </p>
        <p className="dash-note">
          {reason ? `${reason} ` : ""}끝까지 처리되지 않아 사건 숫자를 세지 않습니다.
        </p>
        <div className="dash-row">
          <CommandButton command="case.retry" label="다시 실행" variant="primary" showReason />
          <button type="button" className="button" onClick={() => openCollection("process")}>
            처리 단계 보기
          </button>
        </div>
      </div>
    );
  } else if (active) {
    body = (
      <p className="dash-note" data-testid="overview-waiting">
        처리 중입니다. 끝나면 사건 숫자가 채워집니다.
      </p>
    );
  } else if (error) {
    body = <p className="error-banner">사건 숫자를 불러오지 못했습니다: {error}</p>;
  } else if (empty) {
    body = (
      <div className="dash-state" data-testid="overview-empty">
        <p className="dash-state-title">이 런에서 수집된 항목이 없습니다</p>
        <p className="dash-note">
          타임라인, 파일 후보, 아티팩트, 지표 후보가 모두 0건입니다. 처리 문제와 처리 설정의 수집 계열을
          확인하세요.
        </p>
        <div className="dash-row">
          <button type="button" className="button" onClick={onOpenProcess}>
            처리 화면 보기
          </button>
          <CommandButton command="case.run.add" label="다른 설정으로 런 추가" showReason />
        </div>
      </div>
    );
  } else if (!cards) {
    body = <p className="dash-note">사건 숫자를 불러오는 중입니다…</p>;
  } else {
    const busiest = activity.busiest;
    const busiestText = !events
      ? { value: "없음", pop: "시각이 있는 이벤트가 없습니다" }
      : histogram.isError
        ? { value: "—", pop: "날짜별 활동을 불러오지 못했습니다" }
        : !busiest
          ? { value: "…", pop: "날짜별 활동을 불러오는 중입니다" }
          : {
              value: activity.busiestHour
                ? `${clock(activity.busiestHour.startMs)}~${clock(activity.busiestHour.endMs - 60_000)}`
                : busiest.label,
              pop: `${busiest.label} · ${n(activity.busiestHour?.count ?? busiest.count)}건 (전체 ${n(activity.total)}건의 ${activity.total ? Math.round(((activity.busiestHour?.count ?? busiest.count) / activity.total) * 100) : 0}%)`,
            };
    body = (
      <>
        <ul className="dash-figures" aria-label="질문별 첫 답">
          {cards.map((card) => {
            const count =
              card.count === undefined
                ? "…"
                : card.count === UNKNOWN_COUNT
                  ? "건수 미상"
                  : typeof card.count === "number"
                    ? n(card.count)
                    : card.count;
            const reason = card.node.disabledReason;
            // WHY: a disabled card tells assistive tech why through its visible line (no evidence of that kind in this run).
            const reasonId = reason ? `${headingId}-${card.id}-reason` : undefined;
            return (
              <li key={card.id}>
                <button
                  data-testid="overview-figures.button.question"
                  type="button"
                  className="dash-figure"
                  disabled={Boolean(reason)}
                  onClick={() => onOpenNode(card.node)}
                  aria-label={`${card.label} ${count}건 (${reason ?? card.population}) 열기`}
                  aria-describedby={reasonId}
                >
                  <span className="dash-figure-value">{count}</span>
                  <span className="dash-figure-label">{card.label}</span>
                  <span className="dash-figure-pop" id={reasonId}>
                    {reason ?? card.population}
                  </span>
                </button>
              </li>
            );
          })}
          <li>
            <button
              data-testid="overview-figures.button.busiest"
              type="button"
              className="dash-figure"
              disabled={!busiest}
              onClick={() => {
                const range = activity.busiestHour ?? busiest;
                if (range) openRange(range.startMs, range.endMs);
              }}
              aria-label={`가장 붐빈 시각 ${busiestText.value} (${busiestText.pop}) 타임라인 열기`}
              aria-describedby={busiest ? undefined : `${headingId}-busiest-reason`}
            >
              <span className="dash-figure-value is-time">{busiestText.value}</span>
              <span className="dash-figure-label">가장 붐빈 시각</span>
              <span className="dash-figure-pop" id={busiest ? undefined : `${headingId}-busiest-reason`}>
                {busiestText.pop}
              </span>
            </button>
          </li>
          {verdicts > 0 ? (
            <li className="dash-figure is-marks">
              <span className="dash-figure-value">{n(verdicts)}</span>
              <span className="dash-figure-label">판정</span>
              <span className="dash-figure-pop">이 런에서 판정한 항목</span>
              <ul className="dash-figure-breakdown" aria-label="판정 내역">
                {MARK_ROWS.map((row) => (
                  <li key={row.status}>
                    <button
                      data-testid="overview-figures.button.on-open"
                      type="button"
                      className="dash-link"
                      onClick={() => onOpenReview(row.status)}
                      aria-label={`${row.label} ${n(review?.by_status?.[row.status] ?? 0)}건 검토 보드에서 열기`}
                    >
                      {row.label} <span className="num">{n(review?.by_status?.[row.status] ?? 0)}</span>
                    </button>
                  </li>
                ))}
                <li>
                  <button
                    data-testid="overview-figures.button.on-open-2"
                    type="button"
                    className="dash-link"
                    onClick={() => onOpenReview("include-in-report")}
                    aria-label={`보고서 포함 ${n(review?.report_candidates ?? 0)}건 검토 보드에서 열기`}
                  >
                    보고서 포함 <span className="num">{n(review?.report_candidates ?? 0)}</span>
                  </button>
                </li>
              </ul>
            </li>
          ) : null}
        </ul>
        <p className="dash-note" data-testid="overview-totals">
          전체 파일·아티팩트·타임라인·지표 후보의 전체 수는 왼쪽 트리의 ‘전체 보기’와 ‘고급’에 있습니다.
        </p>
      </>
    );
  }
  return (
    <section className="dash-overview" aria-labelledby={headingId} data-testid="dash-overview">
      <h2 id={headingId}>사건 개요</h2>
      {body}
    </section>
  );
}

// --- 날짜별 활동 (F6) ------------------------------------------------------------

/** Bars past this count scroll inside the section. */
const ACTIVITY_SCROLL_FROM = 14;

function useActivity(runId: string, enabled: boolean) {
  const { route, navigate } = useRoute();
  const { timezone } = useTimezone();
  // WHY: The chart and pivot must count the same population of timestamps with known zones.
  const histogram = useQuery({
    queryKey: ["timeline-histogram", runId, "kind", "instants"],
    queryFn: ({ signal }) => fetchTimelineHistogram(runId, signal, undefined, "kind", true),
    enabled,
    staleTime: 60_000,
    retry: false,
  });
  const activity = activityBars(histogram.data, timezone);
  const openRange = (fromMs: number, toMs: number) =>
    navigate({
      runId,
      collection: "timeline",
      from: new Date(fromMs).toISOString(),
      to: inclusiveTo(toMs),
      ...(route.tz ? { tz: route.tz } : {}),
    });
  const clock = (ms: number) => formatTimestamp(new Date(ms), timezone, { precision: "minute" }).slice(11);
  return { histogram, activity, openRange, clock, timezone };
}

export function ActivityByDate({
  runId,
  completed,
  events,
}: {
  runId: string;
  completed: boolean;
  /** The run's timeline event count (summary); 0 = nothing to draw, undefined = unknown yet. */
  events: number | undefined;
}) {
  const [unfolded, setUnfolded] = useState(false);
  const headingId = useId();
  const { histogram, activity, openRange, clock, timezone } = useActivity(
    runId,
    completed && Boolean(events),
  );
  const undetermined = histogram.data?.zone_undetermined_events ?? 0;
  const zone = zoneShort(timezone, new Date(activity.busiest?.startMs ?? Date.now()));

  let body: ReactNode;
  if (!completed) body = <p className="dash-note">처리가 끝나면 날짜별 이벤트 수를 보여 줍니다.</p>;
  else if (events === 0) body = <p className="dash-note">시각이 있는 이벤트가 없습니다.</p>;
  else if (events === undefined) body = <p className="dash-note">날짜별 활동을 불러오는 중입니다…</p>;
  else if (histogram.isPending) body = <p className="dash-note">날짜별 활동을 불러오는 중입니다…</p>;
  else if (histogram.isError)
    body = <p className="error-banner">날짜별 활동을 불러오지 못했습니다: {histogram.error.message}</p>;
  else if (!activity.busiest) body = <p className="dash-note">시각이 있는 이벤트가 없습니다.</p>;
  else {
    const busiest = activity.busiest;
    const list = activityList(activity, unfolded);
    const share = activity.total ? Math.round((busiest.count / activity.total) * 100) : 0;
    const unitWord = activity.unit === "day" ? "날" : activity.unit === "month" ? "달" : "구간";
    body = (
      <>
        <div className="dash-activity-lead">
          <p>
            가장 붐빈 {unitWord}은 <strong>{busiest.label}</strong>로 {n(busiest.count)}건입니다 (전체{" "}
            {n(activity.total)}건의 {share}%).
            {activity.busiestHour
              ? ` 그날 가장 많은 시간은 ${clock(activity.busiestHour.startMs)}~${clock(activity.busiestHour.endMs - 60_000)} (${n(activity.busiestHour.count)}건)입니다.`
              : ""}
          </p>
          {activity.unit === "range" ? (
            <p className="dash-note" data-testid="activity-ranges">
              서버 집계 구간이 {zone} 하루 경계와 맞지 않아, 날짜로 나누지 않고 집계 구간 그대로 보여 줍니다.
            </p>
          ) : null}
          <button
            data-testid="activity-by-date.button.open-range"
            type="button"
            className="button"
            onClick={() => openRange(busiest.startMs, busiest.endMs)}
          >
            이 {unitWord} 타임라인 열기
          </button>
        </div>
        <ol
          className={`dash-days${list.bars.length > ACTIVITY_SCROLL_FROM ? " is-scroll" : ""}`}
          aria-label={`${activity.unit === "day" ? "날짜별" : activity.unit === "month" ? "달별" : "집계 구간별"} 이벤트 수${unfolded ? "" : ", 많은 순"} (${zone})`}
        >
          {list.bars.map((bar) => (
            <li key={bar.startMs}>
              <button
                data-testid="activity-by-date.button.open-range-2"
                type="button"
                className="dash-day"
                data-busiest={bar === busiest ? "true" : undefined}
                onClick={() => openRange(bar.startMs, bar.endMs)}
                aria-label={`${bar.label} ${n(bar.count)}건, 타임라인 열기`}
              >
                <span className="dash-day-label">{bar.label}</span>
                <span className="dash-day-track" aria-hidden="true">
                  <span
                    className="dash-day-fill"
                    style={{ inlineSize: `${bar.count ? Math.max(2, bar.ratio * 100) : 0}%` }}
                  />
                </span>
                <span className="dash-day-count">{n(bar.count)}</span>
              </button>
            </li>
          ))}
        </ol>
        {list.emptyTotal ? (
          <p className="dash-note" data-testid="activity-fold">
            {unfolded
              ? `0건 구간 ${n(list.emptyTotal)}개를 포함해 날짜순으로 보는 중입니다. `
              : `0건 구간 ${n(list.foldedEmpty)}개 접힘. `}
            <button
              data-testid="activity-by-date.button.fold"
              type="button"
              className="dash-link"
              aria-expanded={unfolded}
              onClick={() => setUnfolded((value) => !value)}
            >
              {unfolded ? "접기" : "펼치기"}
            </button>
          </p>
        ) : null}
      </>
    );
  }
  return (
    <section className="dash-activity" aria-labelledby={headingId} data-testid="dash-activity">
      <h2 id={headingId}>
        날짜별 활동 <span className="dash-section-meta">{zone} 기준</span>
      </h2>
      {body}
      {undetermined ? (
        <p className="dash-note">
          시간대가 정해지지 않은 현지 시각 {n(undetermined)}건은 날짜별 활동에서 제외됩니다.
        </p>
      ) : null}
    </section>
  );
}
