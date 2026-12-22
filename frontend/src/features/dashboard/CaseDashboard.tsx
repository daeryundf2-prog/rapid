/**
 * 접수 dashboard = 사건 개요 (design overhaul F6/F7/F9; plan §9 X1/X9/X10/X18): statuses with
 * their subject, 먼저 할 일, the case's key numbers and activity by date on top, then the detail
 * cards in balanced columns (on a first visit only the case intake cards are open: case info,
 * evidence, settings summary, problems, case memo). Mounted in the grid slot when the route's
 * collection is "intake" (app/IntakePane.tsx).
 */

import { runDisplayName } from "../../app/collections";
import type { CollectionId, ReviewStatus } from "../../contracts/collection";
import { useRoute } from "../../state/hooks";
import { emit, intakeCardOpened } from "../../telemetry/telemetry";
import { useCardLayout } from "./Card";
import { CARD_IDS, type CardId, DEFAULT_COLLAPSED_CARDS } from "./cardCatalog";
import { DashboardSkeleton } from "./DashboardSkeleton";
import { FamilyOverview } from "./FamilyOverview";
import { FirstLook } from "./FirstLook";
import { IntakeCards } from "./IntakeCards";
import { ActivityByDate, Briefing, DashStatus, OverviewFigures, TodoList } from "./Overview";
import { evidenceBriefing, isEmptyRun, type TodoItem } from "./overviewModel";
import { useIntakeOverview } from "./useIntakeOverview";
import "./dashboard.css";

export function CaseDashboard({ runId }: { runId: string }) {
  const { openCollection, navigate } = useRoute();
  const cardLayout = useCardLayout(DEFAULT_COLLAPSED_CARDS);
  const { layout, setCollapsed, setHidden, showAll } = cardLayout;
  const overview = useIntakeOverview(runId);
  const {
    detail,
    completed,
    summary,
    tree,
    review,
    briefing,
    runFinished,
    intake,
    caseDetail,
    marks,
    empty,
    counts,
    seal,
    todo,
    todoReady,
    cards,
  } = overview;

  if (detail.isPending) return <DashboardSkeleton hidden={layout.hidden} />;
  if (detail.isError || !detail.data) {
    return (
      <div className="dash" data-testid="intake-pane">
        <p className="error-banner">접수 정보를 불러오지 못했습니다: {String(detail.error?.message ?? "")}</p>
      </div>
    );
  }

  const run = { ...detail.data, run_id: detail.data.run_id ?? runId };
  const go = (
    collection: CollectionId,
    options: { kind?: string; status?: ReviewStatus; category?: string; q?: string } = {},
  ) => openCollection(collection, options);

  const hiddenCount = CARD_IDS.filter((id) => layout.hidden.includes(id)).length;
  /** Opens (and un-hides) a card, scrolls to it and puts focus on its toggle. */
  const reveal = (id: CardId) => {
    setHidden(id, false);
    setCollapsed(id, false);
    requestAnimationFrame(() => {
      const section = document.querySelector<HTMLElement>(`[data-card="${id}"]`);
      section?.scrollIntoView?.({ block: "start" });
      section?.querySelector<HTMLElement>(".dash-card-toggle")?.focus({ preventScroll: true });
    });
  };
  const onTodo = (item: TodoItem) => {
    if (item.id === "hash") reveal("case-evidence");
    else if (item.id === "problems") go("process");
    else if (item.id === "indicators") go("indicators");
    // 관련 있음 AND 보고서 미포함: the board's 보고서 column reads "포함" / "미포함" (columns/review.ts).
    else
      navigate({
        runId,
        collection: "review",
        status: "relevant",
        cf: [{ col: "report", op: ":", value: "미포함" }],
      });
  };

  const evidenceLines = evidenceBriefing(briefing.data?.lines ?? []);
  return (
    <div className="dash" data-testid="intake-pane">
      <div className="dash-head">
        <h1>{runDisplayName(run)}</h1>
        <DashStatus run={run} caseDetail={caseDetail} />
        {caseDetail ? (
          <p className="dash-crumb" data-testid="case-crumb">
            <span className="visually-hidden">케이스 › 증거 › 처리 작업: </span>
            {caseDetail.case_number} › {intake.evidenceNumber || "—"} › {runId.slice(0, 8)}
          </p>
        ) : null}
        {hiddenCount ? (
          <button type="button" className="button ghost dash-head-action" onClick={showAll}>
            숨긴 카드 {hiddenCount}개 다시 표시
          </button>
        ) : null}
      </div>

      {completed && <FirstLook runId={runId} />}
      <TodoList
        items={todo}
        ready={todoReady}
        waiting={!runFinished}
        completed={completed}
        seal={seal}
        caseId={intake.caseId}
        onAction={(item) => {
          emit(intakeCardOpened(runId, "first_todo", "open"));
          onTodo(item);
        }}
      />

      <Briefing
        lines={evidenceLines}
        processLines={(briefing.data?.lines.length ?? 0) - evidenceLines.length}
        ready={runFinished && briefing.data !== undefined}
        onOpen={(route) => {
          emit(intakeCardOpened(runId, "briefing", "open"));
          navigate({
            runId,
            collection: route.collection as CollectionId,
            kind: route.kind,
            flags: route.flags,
          });
        }}
      />
      <div className="dash-top">
        <OverviewFigures
          run={run}
          cards={completed ? cards : undefined}
          events={counts?.timeline_events}
          empty={completed && isEmptyRun(counts)}
          review={review.data}
          error={summary.isError ? String(summary.error?.message ?? "") : null}
          onOpenNode={(node) => {
            emit(intakeCardOpened(runId, "overview", "open"));
            navigate({ runId, ...(node.target ?? node.route) });
          }}
          onOpenReview={(status) => {
            emit(intakeCardOpened(runId, "overview", "open"));
            go("review", status ? { status } : {});
          }}
          onOpenProcess={() => {
            emit(intakeCardOpened(runId, "overview", "open"));
            go("process");
          }}
        />
        <ActivityByDate runId={runId} completed={completed} events={counts?.timeline_events} />
      </div>

      <details className="dash-raw">
        <summary>계열별 원시 집계 펼치기</summary>

        <FamilyOverview
          runId={runId}
          completed={completed}
          events={counts?.timeline_events}
          tree={tree.data}
          review={marks.data}
          reviewFailed={marks.isError}
          empty={empty}
        />
      </details>

      <IntakeCards runId={runId} run={run} overview={overview} cardLayout={cardLayout} go={go} />
    </div>
  );
}
