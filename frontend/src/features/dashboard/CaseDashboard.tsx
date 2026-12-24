import { shownRunStatus } from "../../api/runs";
import { runDisplayName } from "../../app/collections";
import { RunFailureNote } from "../../components/RunFailure";
import { WaitPanel } from "../../components/WaitPanel";
import type { CollectionId, ReviewStatus } from "../../contracts/collection";
import { useRoute } from "../../state/hooks";
import { emit, intakeCardOpened } from "../../telemetry/telemetry";
import { openList } from "../filters/filterStore";
import { useCardLayout } from "./Card";
import { DEFAULT_COLLAPSED_CARDS } from "./cardCatalog";
import { IntakeCards } from "./IntakeCards";
import { OtherVerdictsNote } from "./OtherVerdictsNote";
import { Briefing, DashStatus, OverviewFigures, TodoList } from "./Overview";
import { evidenceBriefing, isEmptyRun, type TodoItem } from "./overviewModel";
import { useIntakeOverview } from "./useIntakeOverview";
import "./dashboard.css";

export function CaseDashboard({ runId }: { runId: string }) {
  const { openCollection, navigate } = useRoute();
  const cardLayout = useCardLayout(DEFAULT_COLLAPSED_CARDS);
  const overview = useIntakeOverview(runId);
  const {
    detail,
    completed,
    summary,
    review,
    briefing,
    runFinished,
    intake,
    caseDetail,
    counts,
    seal,
    todo,
    todoReady,
    cards,
  } = overview;

  if (detail.isPending) {
    return (
      <div className="dash" data-testid="intake-pane" aria-busy="true">
        <WaitPanel className="floating dash-wait" label="케이스 여는 중…" testId="dash-wait" />
      </div>
    );
  }
  if (detail.isError || !detail.data) {
    return (
      <div className="dash" data-testid="intake-pane">
        <p className="error-banner">접수 정보를 불러오지 못했습니다: {String(detail.error?.message ?? "")}</p>
      </div>
    );
  }

  const run = { ...detail.data, run_id: detail.data.run_id ?? runId };
  const go = (collection: CollectionId, options: { status?: ReviewStatus; q?: string } = {}) =>
    openCollection(collection, options);

  const revealEvidence = () => {
    cardLayout.setCollapsed("case-evidence", false);
    requestAnimationFrame(() => {
      const section = document.querySelector<HTMLElement>('[data-card="case-evidence"]');
      section?.scrollIntoView?.({ block: "start" });
      section?.querySelector<HTMLElement>(".dash-card-toggle")?.focus({ preventScroll: true });
    });
  };
  const onTodo = (item: TodoItem) => {
    if (item.id === "hash") revealEvidence();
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
  const briefingNotice = briefing.data
    ? null
    : !completed
      ? "끝까지 처리되지 않아 브리핑이 없습니다."
      : briefing.isError
        ? `브리핑을 불러오지 못했습니다: ${briefing.error.message}`
        : "브리핑을 불러오는 중입니다…";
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
      </div>

      {shownRunStatus(run) === "partial" ? <RunFailureNote run={run} /> : null}
      <OtherVerdictsNote cases={review.data?.other_cases} />

      <TodoList
        items={todo}
        ready={todoReady}
        waiting={!runFinished}
        completed={completed}
        seal={seal}
        caseId={intake.caseId}
        onAction={(item) => {
          emit(intakeCardOpened(runId, "first_todo"));
          onTodo(item);
        }}
      />

      {/* While the run works, 먼저 할 일 says once that the results come later. */}
      {runFinished ? (
        <>
          <Briefing
            lines={evidenceLines}
            processLines={(briefing.data?.lines.length ?? 0) - evidenceLines.length}
            notice={briefingNotice}
            onOpen={(route) => {
              emit(intakeCardOpened(runId, "briefing"));
              navigate({
                runId,
                collection: route.collection as CollectionId,
                kind: route.kind,
                flags: route.flags,
              });
            }}
          />

          <OverviewFigures
            run={run}
            cards={completed ? cards : undefined}
            events={counts?.timeline_events}
            empty={completed && isEmptyRun(counts)}
            review={review.data}
            error={summary.isError ? String(summary.error?.message ?? "") : null}
            onOpenNode={(node) => {
              emit(intakeCardOpened(runId, "overview"));
              openList({ runId, ...(node.target ?? node.route) });
            }}
            onOpenReview={(status) => {
              emit(intakeCardOpened(runId, "overview"));
              go("review", status ? { status } : {});
            }}
            onOpenProcess={() => {
              emit(intakeCardOpened(runId, "overview"));
              go("process");
            }}
          />
        </>
      ) : null}

      <IntakeCards runId={runId} overview={overview} cardLayout={cardLayout} go={go} />
    </div>
  );
}
