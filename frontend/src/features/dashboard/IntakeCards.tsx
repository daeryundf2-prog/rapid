import type { CollectionId, ReviewStatus } from "../../contracts/collection";
import { emit, intakeCardOpened } from "../../telemetry/telemetry";
import { useSearchState } from "../case/searchState";
import { ArtifactFamilyChart } from "./ArtifactFamilyChart";
import { Card, CardEmpty, CardError, CardLoading, type useCardLayout } from "./Card";
import { CARD_KIND, CARD_META, type CardId } from "./cardCatalog";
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
import { CaseEvidenceCard, CaseInfoCard, CaseMemoCard, NoCaseLink, UnanalyzedCard } from "./caseCards";
import { disclosureItems, runWarnings } from "./disclosures";
import { stageRows } from "./model";
import type { RunDetail } from "./useDashboardData";
import type { IntakeOverview } from "./useIntakeOverview";

const WAIT_FOR_RUN = "처리 작업이 완료되면 표시됩니다.";

/** The detail cards under the overview, in balanced columns; hidden cards are left out. */
export function IntakeCards({
  runId,
  run,
  overview,
  cardLayout,
  go,
}: {
  runId: string;
  run: RunDetail;
  overview: IntakeOverview;
  cardLayout: ReturnType<typeof useCardLayout>;
  go: (
    collection: CollectionId,
    options?: { kind?: string; status?: ReviewStatus; category?: string; q?: string },
  ) => void;
}) {
  const applySaved = useSearchState((s) => s.applySaved);
  const { layout, setCollapsed, setHidden } = cardLayout;
  const {
    detail,
    completed,
    summary,
    tree,
    review,
    saved,
    dashboard,
    notes,
    issues,
    snapshot,
    runFinished,
    intake,
    caseDetail,
    counts,
    categories,
    reviewRows,
    keywords,
  } = overview;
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
  return (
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
          {...cardProps("case-evidence", () => void intake.detail.refetch())}
          meta={
            caseDetail
              ? `증거 ${caseDetail.evidence_count}건, 처리 작업 ${caseDetail.run_count}개`
              : undefined
          }
        >
          {snapshot.isPending || (intake.caseId && intake.detail.isPending) ? (
            <CardLoading />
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
          {...cardProps("case-memo", () => void intake.notes.refetch())}
          meta={intake.notes.data ? `${intake.notes.data.count}건` : undefined}
        >
          {snapshot.isPending || (intake.caseId && intake.notes.isPending) ? (
            <CardLoading />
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
            <KeywordCard
              runId={runId}
              rows={keywords}
              enabled={completed && !layout.collapsed.includes("keywords")}
              onOpen={(row) => {
                if (row.savedSearch) applySaved(row.savedSearch, runId);
                go("search", { q: row.query });
              }}
            />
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
  );
}
