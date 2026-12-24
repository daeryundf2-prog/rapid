/**
 * 접수 dashboard = 사건 개요 (design overhaul F6/F7/F9; plan §9 X1/X9/X10/X18): statuses with
 * their subject, 먼저 할 일, the case's key numbers and activity by date on top, then the detail
 * cards in balanced columns (on a first visit only the case intake cards are open: case info,
 * evidence, settings summary, problems, case memo). Mounted in the grid slot when the route's
 * collection is "intake" (app/IntakePane.tsx).
 */

import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { getReviewMap } from "../../api/caseDb";
import { runDisplayName } from "../../app/collections";
import { WaitPanel } from "../../components/WaitPanel";
import type { CollectionId, ReviewStatus } from "../../contracts/collection";
import type { IconName } from "../../icons";
import { useRoute } from "../../state/hooks";
import { isRunActive } from "../../state/slices/runs";
import { emit, type IntakeCard, intakeCardOpened } from "../../telemetry/telemetry";
import { useRunCaseLink } from "../case/caseLink";
import { runSeal } from "../case/integrity";
import { useSearchState } from "../case/searchState";
import { reviewMapKey } from "../grid/reviewMap";
import { useTreeState } from "../tree/useTreeModel";
import { ArtifactFamilyChart } from "./ArtifactFamilyChart";
import { Card, CardEmpty, CardError, CardLoading, useCardLayout } from "./Card";
import {
  CaseNotesCard,
  CategoryCard,
  DisclosuresCard,
  EvidenceCard,
  ExportsCard,
  KeywordCard,
  ProcessingCard,
  ReviewCard,
  StartCard,
} from "./cards";
import {
  CaseEvidenceCard,
  CaseInfoCard,
  CaseMemoCard,
  NoCaseLink,
  UnanalyzedCard,
  useCaseIntakeData,
} from "./caseCards";
import { disclosureItems, runWarnings } from "./disclosures";
import { FamilyOverview } from "./FamilyOverview";
import { FirstLook } from "./FirstLook";
import { emptyFamilies } from "./familyModel";
import { categoryBars, keywordRows, reviewSummary, stageRows } from "./model";
import { ActivityByDate, Briefing, DashStatus, OverviewFigures, TodoList } from "./Overview";
import { evidenceBriefing, isEmptyRun, questionCards, type TodoItem, todoItems } from "./overviewModel";
import { useDashboardData } from "./useDashboardData";
import "./dashboard.css";

export const CARD_IDS = [
  // WHY: case identity and its evidence first (AXIOM adoption E1): the first three stay open on a first visit.
  "case-info",
  "case-evidence",
  "case-memo",
  "unanalyzed",
  "notes",
  "evidence",
  "categories",
  "artifact-families",
  "processing",
  "disclosures",
  "review",
  "keywords",
  "exports",
  "start",
] as const;
export type CardId = (typeof CARD_IDS)[number];

/**
 * Collapsed until the examiner opens them (the overview above already carries their headline).
 * 시작할 곳 stays open: whoever opens a case for the first time must see what to do next without
 * hunting for it (console complexity review).
 */
export const DEFAULT_COLLAPSED_CARDS: readonly CardId[] = CARD_IDS.slice(3).filter((id) => id !== "start");

// WHY: this event's schema (approved-p0.json event:intake.card_opened) lists these card kinds; a CardId this table does not name still records "other" so no dashboard card is left uncounted.
const CARD_KIND: Partial<Record<CardId, IntakeCard>> = {
  unanalyzed: "unanalyzed",
  evidence: "evidence_source",
};

const CARD_META: Record<CardId, { title: string; icon: IconName }> = {
  "case-info": { title: "사건 정보", icon: "inbox" },
  "case-evidence": { title: "증거 목록", icon: "hard-drive" },
  "case-memo": { title: "케이스 메모", icon: "message" },
  unanalyzed: { title: "분석 못 한 데이터", icon: "alert" },
  notes: { title: "케이스 요약 노트", icon: "file-text" },
  evidence: { title: "증거 소스", icon: "hard-drive" },
  categories: { title: "아티팩트 범주", icon: "layers" },
  "artifact-families": { title: "아티팩트 계열별 행 수", icon: "layers" },
  processing: { title: "케이스 처리 세부", icon: "clock" },
  disclosures: { title: "공개 사항", icon: "alert" },
  review: { title: "태그 및 리뷰 상태", icon: "tag" },
  keywords: { title: "키워드 일치", icon: "search" },
  exports: { title: "내보내기/보고서 이력", icon: "download" },
  start: { title: "시작할 곳", icon: "arrow-right" },
};

const WAIT_FOR_RUN = "처리 작업이 완료되면 표시됩니다.";

export function CaseDashboard({ runId }: { runId: string }) {
  const { openCollection, navigate } = useRoute();
  const applySaved = useSearchState((s) => s.applySaved);
  const data = useDashboardData(runId);
  const { layout, setCollapsed, setHidden, showAll } = useCardLayout(DEFAULT_COLLAPSED_CARDS);
  const { detail, completed, summary, tree, review, saved, dashboard, notes, issues, briefing } = data;
  const snapshot = useRunCaseLink(runId);
  const runFinished = Boolean(detail.data) && !isRunActive(detail.data);
  const intake = useCaseIntakeData(runId, snapshot.data, runFinished);
  const caseDetail = intake.detail.data;
  // The raw marks (not the locator map): marks without a run-output locator still count. A
  // truncated map makes the mark-based to-dos bounds (todoItems says so).
  const marks = useQuery({
    queryKey: [...reviewMapKey(runId), "marks"],
    queryFn: ({ signal }) =>
      getReviewMap(runId, signal).then((payload) => ({
        marks: payload.marks ?? [],
        truncated: payload.truncated === true,
      })),
    enabled: completed,
    retry: false,
  });
  // WHY: The dashboard's empty family count must agree with the evidence tree's own model.
  const treeState = useTreeState(runId);
  const empty = useMemo(
    () => (treeState.treeSettled ? emptyFamilies(treeState.model) : undefined),
    [treeState.treeSettled, treeState.model],
  );

  const counts = summary.data?.summary?.counts;
  const categories = useMemo(() => categoryBars(tree.data), [tree.data]);
  const reviewRows = useMemo(() => reviewSummary(review.data), [review.data]);
  const keywords = useMemo(
    () => keywordRows(dashboard.data?.profile.keywords ?? [], saved.data ?? []),
    [dashboard.data, saved.data],
  );
  // The run's own evidence only: a forced or unresolved link never borrows a check (audit #1).
  const seal = useMemo(
    () => (caseDetail ? runSeal(caseDetail.evidence, snapshot.data) : null),
    [caseDetail, snapshot.data],
  );
  const todo = useMemo(
    () =>
      todoItems({
        seal,
        problems: intake.problems.data,
        indicators: counts?.indicators,
        marks: marks.data?.marks,
        marksTruncated: marks.data?.truncated,
      }),
    [seal, intake.problems.data, counts?.indicators, marks.data],
  );
  const cards = useMemo(
    () => (treeState.treeSettled ? questionCards(treeState.model) : undefined),
    [treeState.treeSettled, treeState.model],
  );

  if (detail.isPending) {
    // The final card shells in their final order, skeleton lines inside (review #11): nothing
    // jumps when the data arrives.
    const shells = CARD_IDS.filter((id) => !layout.hidden.includes(id));
    return (
      <div className="dash" data-testid="intake-pane" aria-busy="true">
        <WaitPanel className="floating dash-wait" label="케이스 여는 중…" testId="dash-wait" />
        <div className="dash-grid">
          {shells.map((id) => (
            <section key={id} className="dash-card" aria-label={CARD_META[id].title}>
              <div className="dash-card-head">
                {/* Not a heading yet: the loaded card's own h2 replaces it (one outline). */}
                <span className="dash-card-title-static">{CARD_META[id].title}</span>
              </div>
              <div className="dash-card-body">
                <div className="dash-skeleton" aria-hidden="true">
                  <span className="skeleton" style={{ width: "60%" }} />
                  <span className="skeleton" style={{ width: "30%" }} />
                  <span className="skeleton" style={{ width: "45%" }} />
                </div>
              </div>
            </section>
          ))}
        </div>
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
  const go = (
    collection: CollectionId,
    options: { kind?: string; status?: ReviewStatus; category?: string; q?: string } = {},
  ) => openCollection(collection, options);

  const cardProps = (id: CardId, refresh?: () => void) => {
    const kind = CARD_KIND[id] ?? "other";
    return {
      id,
      title: CARD_META[id].title,
      icon: CARD_META[id].icon,
      collapsed: layout.collapsed.includes(id),
      onCollapsedChange: (value: boolean) => {
        setCollapsed(id, value);
        if (!value) emit(intakeCardOpened(runId, kind, "open"));
      },
      onHide: () => {
        setHidden(id, true);
        emit(intakeCardOpened(runId, kind, "hide"));
      },
      onRefresh: refresh
        ? () => {
            refresh();
            emit(intakeCardOpened(runId, kind, "refresh"));
          }
        : undefined,
    };
  };
  const visible = (id: CardId) => !layout.hidden.includes(id);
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
  const known = (query: { data?: unknown; isError: boolean }) => query.data !== undefined || query.isError;
  const todoReady =
    runFinished &&
    known(intake.problems) &&
    (!completed || (known(marks) && known(summary))) &&
    known(snapshot) &&
    (!intake.caseId || known(intake.detail));
  const failedChecks = [
    snapshot.isError ? "케이스 연결" : "",
    intake.detail.isError ? "증거 해시" : "",
    intake.problems.isError ? "처리 문제" : "",
    summary.isError ? "지표 후보" : "",
    marks.isError ? "판정 목록" : "",
  ].filter(Boolean);
  const keywordErrors = [dashboard, review, saved].filter((query) => query.isError);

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
        failed={failedChecks}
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
        lines={evidenceBriefing(briefing.data?.lines ?? [])}
        ready={runFinished && briefing.data !== undefined}
        error={briefing.isError ? briefing.error.message : null}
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
        <ActivityByDate
          runId={runId}
          completed={completed}
          events={counts?.timeline_events}
          error={summary.isError ? summary.error.message : null}
        />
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

      <div className="dash-grid">
        {visible("case-info") ? (
          <Card
            {...cardProps("case-info", () => {
              void snapshot.refetch();
              void intake.detail.refetch();
            })}
            meta={caseDetail ? caseDetail.case_number : snapshot.data ? "케이스 없음" : undefined}
          >
            {snapshot.isPending || (intake.caseId && intake.detail.isPending) ? (
              <CardLoading />
            ) : snapshot.isError ? (
              <CardError error={snapshot.error} />
            ) : !intake.caseId ? (
              <NoCaseLink />
            ) : intake.detail.isError || !caseDetail ? (
              <CardError error={intake.detail.error} />
            ) : (
              <CaseInfoCard detail={caseDetail} />
            )}
          </Card>
        ) : null}

        {visible("case-evidence") ? (
          <Card
            {...cardProps("case-evidence", () => {
              void snapshot.refetch();
              void intake.detail.refetch();
            })}
            meta={
              caseDetail
                ? `증거 ${caseDetail.evidence_count}건, 처리 작업 ${caseDetail.run_count}개`
                : undefined
            }
          >
            {snapshot.isPending || (intake.caseId && intake.detail.isPending) ? (
              <CardLoading />
            ) : snapshot.isError ? (
              <CardError error={snapshot.error} />
            ) : !intake.caseId ? (
              <CardEmpty title="증거 목록">
                케이스에 연결하면 케이스의 증거와 증거별 처리 작업이 표시됩니다.
              </CardEmpty>
            ) : intake.detail.isError || !caseDetail ? (
              <CardError error={intake.detail.error} />
            ) : (
              <CaseEvidenceCard detail={caseDetail} currentRunId={runId} />
            )}
          </Card>
        ) : null}

        {visible("unanalyzed") ? (
          <Card
            {...cardProps("unanalyzed", () => void intake.problems.refetch())}
            meta={
              intake.problems.data?.unanalyzed
                ? `${intake.problems.data.unanalyzed.total.toLocaleString("ko-KR")}건`
                : undefined
            }
          >
            {!runFinished ? (
              <CardEmpty title="분석 못 한 데이터">{WAIT_FOR_RUN}</CardEmpty>
            ) : intake.problems.isPending ? (
              <CardLoading />
            ) : intake.problems.isError || !intake.problems.data ? (
              <CardError error={intake.problems.error} />
            ) : (
              <UnanalyzedCard unanalyzed={intake.problems.data.unanalyzed ?? { total: 0, groups: [] }} />
            )}
          </Card>
        ) : null}

        {visible("case-memo") ? (
          <Card
            {...cardProps("case-memo", () => {
              void snapshot.refetch();
              void intake.notes.refetch();
            })}
            meta={intake.notes.data ? `${intake.notes.data.count}건` : undefined}
          >
            {snapshot.isPending || (intake.caseId && intake.notes.isPending) ? (
              <CardLoading />
            ) : snapshot.isError ? (
              <CardError error={snapshot.error} />
            ) : !intake.caseId ? (
              <CardEmpty title="케이스 메모">
                케이스에 연결하면 작성자·시각이 남는 케이스 메모를 쓸 수 있습니다.
              </CardEmpty>
            ) : intake.notes.isError || !intake.notes.data ? (
              <CardError error={intake.notes.error} />
            ) : (
              <CaseMemoCard
                caseId={intake.caseId}
                examiner={caseDetail?.examiner ?? ""}
                notes={intake.notes.data}
              />
            )}
          </Card>
        ) : null}

        {visible("notes") ? (
          <Card {...cardProps("notes", () => void notes.refetch())}>
            {notes.isPending ? (
              <CardLoading />
            ) : notes.isError ? (
              <CardError error={notes.error} />
            ) : (
              <CaseNotesCard runId={runId} notes={notes.data} />
            )}
          </Card>
        ) : null}

        {visible("evidence") ? (
          <Card {...cardProps("evidence", () => void dashboard.refetch())}>
            {dashboard.isPending ? (
              <CardLoading />
            ) : dashboard.isError || !dashboard.data ? (
              <CardError error={dashboard.error} />
            ) : (
              <EvidenceCard
                source={dashboard.data.evidence_source}
                counts={counts}
                onOpenFiles={() => go("files")}
              />
            )}
          </Card>
        ) : null}

        {visible("categories") ? (
          <Card
            {...cardProps("categories", () => void tree.refetch())}
            meta={completed && tree.data ? `전체 ${categories.total.toLocaleString("ko-KR")}건` : undefined}
          >
            {!completed ? (
              <CardEmpty title="아티팩트 범주">{WAIT_FOR_RUN}</CardEmpty>
            ) : tree.isPending ? (
              <CardLoading />
            ) : tree.isError ? (
              <CardError error={tree.error} />
            ) : (
              <CategoryCard
                bars={categories.bars}
                total={categories.total}
                sourceName={dashboard.data?.evidence_source.name}
                onOpenCategory={(category) => go("artifacts", { category })}
              />
            )}
          </Card>
        ) : null}

        {visible("artifact-families") ? (
          <Card {...cardProps("artifact-families")}>
            {completed ? (
              <ArtifactFamilyChart runId={runId} />
            ) : (
              <p className="dash-note">완료된 처리 작업에서 계열별 행 수를 볼 수 있습니다.</p>
            )}
          </Card>
        ) : null}

        {visible("processing") ? (
          <Card {...cardProps("processing", () => void detail.refetch())}>
            <ProcessingCard
              run={run}
              stages={stageRows(run.progress)}
              issues={issues.data?.rows}
              issuesError={issues.error?.message}
              onOpenOutputs={() => {
                if (completed) go("outputs");
              }}
            />
          </Card>
        ) : null}

        {visible("disclosures") ? (
          <Card
            {...cardProps("disclosures", () => void summary.refetch())}
            meta={
              completed && summary.data
                ? (() => {
                    const warn = disclosureItems(summary.data).filter((item) => item.tone === "warn").length;
                    return warn ? `확인 필요 ${warn}` : undefined;
                  })()
                : undefined
            }
          >
            {!completed ? (
              <CardEmpty title="공개 사항">{WAIT_FOR_RUN}</CardEmpty>
            ) : summary.isPending ? (
              <CardLoading />
            ) : summary.isError ? (
              <CardError error={summary.error} />
            ) : (
              <DisclosuresCard items={disclosureItems(summary.data)} warnings={runWarnings(summary.data)} />
            )}
          </Card>
        ) : null}

        {visible("review") ? (
          <Card
            {...cardProps("review", () => void review.refetch())}
            meta={review.data ? `표시 ${reviewRows.total.toLocaleString("ko-KR")}건` : undefined}
          >
            {!completed ? (
              <CardEmpty title="리뷰 상태">{WAIT_FOR_RUN}</CardEmpty>
            ) : review.isPending ? (
              <CardLoading />
            ) : review.isError ? (
              <CardError error={review.error} />
            ) : (
              <ReviewCard rows={reviewRows.rows} onOpenStatus={(status) => go("review", { status })} />
            )}
          </Card>
        ) : null}

        {visible("keywords") ? (
          <Card {...cardProps("keywords", () => void saved.refetch())}>
            {!completed ? (
              <CardEmpty title="키워드 일치">{WAIT_FOR_RUN}</CardEmpty>
            ) : dashboard.isPending ? (
              <CardLoading />
            ) : (
              <>
                {keywordErrors.map((query, index) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: fixed set of queries, no identity of their own
                  <CardError key={index} error={query.error} />
                ))}
                {keywords.length || !keywordErrors.length ? (
                  <KeywordCard
                    runId={runId}
                    rows={keywords}
                    enabled={completed && !layout.collapsed.includes("keywords")}
                    onOpen={(row) => {
                      if (row.savedSearch) applySaved(row.savedSearch, runId);
                      go("search", { q: row.query });
                    }}
                  />
                ) : null}
              </>
            )}
          </Card>
        ) : null}

        {visible("exports") ? (
          <Card {...cardProps("exports", () => void dashboard.refetch())}>
            {!completed ? (
              <CardEmpty title="내보내기 이력">{WAIT_FOR_RUN}</CardEmpty>
            ) : dashboard.isPending ? (
              <CardLoading />
            ) : dashboard.isError || !dashboard.data ? (
              <CardError error={dashboard.error} />
            ) : (
              <ExportsCard entries={dashboard.data.exports} />
            )}
          </Card>
        ) : null}

        {visible("start") ? (
          <Card {...cardProps("start")}>
            <StartCard onGo={(target) => go(target)} />
          </Card>
        ) : null}
      </div>
    </div>
  );
}
