import { type CSSProperties, Fragment, type ReactNode, useId } from "react";
import type { ReviewCounts } from "../../api/caseDb";
import type { CaseDetail } from "../../api/cases";
import type { BriefingLine, BriefingRoute, BriefingSeverity } from "../../api/dashboard";
import { normalizeRunStatus, shownRunStatus } from "../../api/runs";
import { CommandButton } from "../../commands/CommandButton";
import { StatusBadge } from "../../components/Badge";
import { RunFailureNote } from "../../components/RunFailure";
import { WaitPanel } from "../../components/WaitPanel";
import type { ReviewStatus } from "../../contracts/collection";
import { Icon, type IconName } from "../../icons";
import { useRoute } from "../../state/hooks";
import { useRehash } from "../case/IntegritySeal";
import type { Seal } from "../case/integrity";
import { ReasonButton } from "../case/ReasonButton";
import { formatCount } from "../grid/gridUtils";
import { reviewCount } from "../tree/model";
import { UNKNOWN_COUNT } from "../tree/model/analysisCounts";
import type { TreeModelNode } from "../tree/model/types";
import {
  type QuestionCard,
  shareText,
  type TodoItem,
  todoNoneSentence,
  todoRehashTargets,
  verdictCount,
} from "./overviewModel";
import { useActivity } from "./useActivity";
import type { RunDetail } from "./useDashboardData";

// --- 상태 (F9) -------------------------------------------------------------------

// WHY: unread evidence is told once, by 먼저 할 일 with its link; the head names only a run or case state that is not the usual one.
export function DashStatus({ run, caseDetail }: { run: RunDetail; caseDetail: CaseDetail | undefined }) {
  const status = shownRunStatus(run);
  const showStatus = status !== "completed";
  const closed = caseDetail?.status === "closed";
  if (!showStatus && !closed) return null;
  return (
    <dl className="dash-status" data-testid="dash-status">
      {showStatus ? (
        <div>
          <dt>처리</dt>
          <dd>
            <StatusBadge status={status} />
          </dd>
        </div>
      ) : null}
      {closed ? (
        <div>
          <dt>사건</dt>
          <dd>종결</dd>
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
  processLines,
  notice = null,
  onOpen,
}: {
  lines: BriefingLine[];
  /** WHY: processing lines are no evidence findings; their count is said, not hidden. */
  processLines: number;
  notice?: string | null;
  onOpen: (route: BriefingRoute) => void;
}) {
  const headingId = useId();
  return (
    <section className="dash-briefing" aria-labelledby={headingId} data-testid="dash-briefing">
      <h2 id={headingId}>브리핑</h2>
      {notice ? (
        <p className="dash-note">{notice}</p>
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
        <p className="dash-note">
          증거에 관한 브리핑 문장이 없습니다.
          {processLines ? ` 처리 상태에 관한 ${formatCount(processLines)}건은 처리 화면에서 봅니다.` : ""}
        </p>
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
  // WHY: a run that ended without evidence results has one key action, 이어서 실행 in 사건 개요 (OverviewFigures).
  const keyed = waiting || completed;
  const act = (item: TodoItem) => {
    if (item.id === "hash" && caseId && targets.length) rehash.mutate(targets);
    else onAction(item);
  };
  return (
    <section className="dash-todo" aria-labelledby={headingId} data-testid="dash-todo">
      <h2 id={headingId}>먼저 할 일</h2>
      {items.length ? (
        <ul className="dash-todo-list">
          {items.map((item, index) => (
            <li key={item.id} className="dash-todo-item" data-severity={item.severity}>
              <Icon name={TODO_ICON[item.severity]} size={16} className="dash-todo-icon" />
              <span className="dash-todo-text">{item.text}</span>
              <ReasonButton
                className={keyed && index === 0 ? "button primary" : "button"}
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

export function figureColumns(tiles: number): CSSProperties {
  const even = (most: number) => Math.max(1, Math.ceil(tiles / Math.ceil(tiles / most)));
  return { "--wide": even(8), "--middle": even(6), "--narrow": even(3) } as CSSProperties;
}

const MARK_ROWS: ReadonlyArray<{ status: ReviewStatus; label: string }> = [
  { status: "relevant", label: "관련 있음" },
  { status: "needs-review", label: "재검토" },
  { status: "excluded", label: "제외" },
];

function FigureList({
  headingId,
  cards,
  events,
  range: { histogram, activity, openRange, clock },
  review,
  onOpenNode,
  onOpenReview,
}: {
  headingId: string;
  cards: QuestionCard[];
  events: number | undefined;
  range: ReturnType<typeof useActivity>;
  review: ReviewCounts | undefined;
  onOpenNode: (node: TreeModelNode) => void;
  onOpenReview: (status?: ReviewStatus) => void;
}) {
  const { openCollection } = useRoute();
  const verdicts = verdictCount(review);
  const busiest = activity.busiest;
  const undetermined = histogram.data?.zone_undetermined_events ?? 0;
  const dateOnly = histogram.data?.date_only_events ?? 0;
  const left = [
    undetermined ? `시간대 미확정 ${formatCount(undetermined)}건` : "",
    dateOnly ? `날짜만 기록됨 ${formatCount(dateOnly)}건` : "",
  ]
    .filter(Boolean)
    .join(" · ");
  const busiestText =
    events === 0
      ? { value: "없음", pop: "시각이 있는 이벤트가 없습니다" }
      : histogram.isError
        ? { value: "—", pop: "날짜별 활동을 불러오지 못했습니다" }
        : busiest
          ? {
              value: activity.busiestHour
                ? `${clock(activity.busiestHour.startMs)}~${clock(activity.busiestHour.endMs - 60_000)}`
                : busiest.label,
              pop: `${activity.busiestHour ? `${busiest.label} · ` : ""}${formatCount(activity.busiestHour?.count ?? busiest.count)}건 (시각이 확정된 ${formatCount(activity.total)}건의 ${shareText(activity.busiestHour?.count ?? busiest.count, activity.total)})${left ? ` · ${left} 제외` : ""}`,
            }
          : events === undefined || histogram.isPending
            ? { value: "…", pop: "날짜별 활동을 불러오는 중입니다" }
            : {
                value: "—",
                pop: left
                  ? `시각이 확정된 이벤트가 없습니다 · ${left}만 있음`
                  : "시각이 확정된 이벤트가 없습니다",
              };
  const isEmpty = (card: QuestionCard) => card.count === 0;
  const shown = cards.filter((card) => !isEmpty(card));
  const tiles = shown.length + (events === 0 ? 0 : 1);
  const names = (listed: QuestionCard[]) =>
    listed.map((card) => ({
      id: card.id,
      label: [
        card.label,
        ...[card.gap === "partial" ? "일부만 처리" : "", card.node.remark ?? ""]
          .filter(Boolean)
          .map((part) => `(${part})`),
      ].join(""),
      reason: card.node.disabledReason,
      onOpen: () => onOpenNode(card.node),
    }));
  const none = [
    ...names(cards.filter((card) => isEmpty(card) && !card.gap)),
    ...(events === 0
      ? [
          {
            id: "timeline",
            label: "타임라인",
            reason: "시각이 있는 이벤트가 없습니다",
            onOpen: () => openCollection("timeline"),
          },
        ]
      : []),
  ];
  const notProcessed = names(cards.filter((card) => isEmpty(card) && card.gap));
  return (
    <>
      <ul className="dash-figures" aria-label="질문별 첫 답" style={figureColumns(tiles)}>
        {shown.map((card) => {
          const count =
            card.count === undefined
              ? "…"
              : card.count === UNKNOWN_COUNT
                ? "건수 미상"
                : typeof card.count === "number"
                  ? formatCount(card.count)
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
        {events === 0 ? null : (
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
              <span className="dash-figure-value">{busiestText.value}</span>
              <span className="dash-figure-label">가장 붐빈 시각</span>
              <span className="dash-figure-pop" id={busiest ? undefined : `${headingId}-busiest-reason`}>
                {busiestText.pop}
              </span>
            </button>
          </li>
        )}
        {verdicts > 0 ? (
          <li className="dash-figure is-marks">
            <span className="dash-figure-value">{formatCount(verdicts)}</span>
            <span className="dash-figure-label">판정</span>
            <span className="dash-figure-pop">이 처리 작업에서 판정한 항목</span>
            <ul className="dash-figure-breakdown" aria-label="판정 내역">
              {MARK_ROWS.map((row) => (
                <li key={row.status}>
                  <button
                    data-testid="overview-figures.button.on-open"
                    type="button"
                    className="dash-link"
                    onClick={() => onOpenReview(row.status)}
                    aria-label={`${row.label} ${formatCount(review?.by_status?.[row.status] ?? 0)}건 검토 보드에서 열기`}
                  >
                    {row.label}{" "}
                    <span className="num">{formatCount(review?.by_status?.[row.status] ?? 0)}</span>
                  </button>
                </li>
              ))}
              <li>
                <button
                  data-testid="overview-figures.button.on-open-2"
                  type="button"
                  className="dash-link"
                  onClick={() => onOpenReview("include-in-report")}
                  aria-label={`보고서 포함 ${formatCount(review?.report_candidates ?? 0)}건 검토 보드에서 열기`}
                >
                  보고서 포함 <span className="num">{formatCount(review?.report_candidates ?? 0)}</span>
                </button>
              </li>
            </ul>
          </li>
        ) : null}
      </ul>
      <NameLine label="기록 없음" items={none} />
      <NameLine label="처리하지 않음" items={notProcessed} />
    </>
  );
}

function NameLine({
  label,
  items,
}: {
  label: string;
  items: { id: string; label: string; reason?: string; onOpen: () => void }[];
}) {
  if (!items.length) return null;
  return (
    <p className="dash-name-line">
      {label}:{" "}
      {items.map((item, index) => (
        <Fragment key={item.id}>
          {index ? ", " : ""}
          <button
            data-testid="overview-figures.button.name"
            type="button"
            className="dash-link"
            title={item.reason}
            onClick={item.onOpen}
          >
            {item.label}
          </button>
        </Fragment>
      ))}
    </p>
  );
}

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
  const range = useActivity(run.run_id ?? "", !failed && Boolean(events));
  let body: ReactNode;
  if (failed) {
    body = (
      <div className="dash-state" data-testid="overview-failed">
        <p className="dash-state-title">
          {status === "failed"
            ? "처리가 실패했습니다"
            : status === "cancelled"
              ? "처리를 취소했습니다"
              : "처리가 중단되었습니다"}
        </p>
        <RunFailureNote run={{ ...run, run_id: run.run_id ?? "" }} />
        <p className="dash-note">끝까지 처리되지 않아 사건 숫자를 세지 않습니다.</p>
        <div className="dash-row">
          <CommandButton command="run.resume" label="이어서 실행" variant="primary" showReason />
          <button type="button" className="button" onClick={() => openCollection("process")}>
            처리 단계 보기
          </button>
        </div>
      </div>
    );
  } else if (error) {
    body = <p className="error-text">사건 숫자를 불러오지 못했습니다: {error}</p>;
  } else if (empty) {
    body = (
      <div className="dash-state" data-testid="overview-empty">
        <p className="dash-state-title">이 처리 작업에서 수집된 항목이 없습니다</p>
        <p className="dash-note">
          타임라인, 파일 후보, 아티팩트, 지표 후보가 모두 0건입니다. 처리 문제와 처리 설정의 수집 계열을
          확인하세요.
        </p>
        <div className="dash-row">
          <button type="button" className="button" onClick={onOpenProcess}>
            처리 화면 보기
          </button>
          <CommandButton command="case.run.add" label="다른 설정으로 처리 작업 추가" showReason />
        </div>
      </div>
    );
  } else if (!cards) {
    body = <WaitPanel label="사건 숫자를 불러오는 중…" />;
  } else {
    body = (
      <FigureList
        headingId={headingId}
        cards={cards}
        events={events}
        range={range}
        review={review}
        onOpenNode={onOpenNode}
        onOpenReview={onOpenReview}
      />
    );
  }
  return (
    <section className="dash-overview" aria-labelledby={headingId} data-testid="dash-overview">
      <h2 id={headingId}>사건 개요</h2>
      {body}
    </section>
  );
}
