import type { ReactNode } from "react";
import type { CollectionId } from "../../contracts/collection";
import { useRunWithoutResults } from "../../state/hooks";
import { emit, intakeCardOpened } from "../../telemetry/telemetry";
import { useSearchState } from "../case/searchState";
import { Card, CardEmpty, CardError, type CardLayoutState, CardLoading } from "./Card";
import { CARD_KIND, CARD_TITLE, type CardId } from "./cardCatalog";
import { CaseNotesCard, DisclosuresCard, EvidenceCard, KeywordCard } from "./cards";
import { CaseEvidenceCard, CaseInfoCard, CaseMemoCard, NoCaseLink, UnanalyzedCard } from "./caseCards";
import { disclosureItems, runWarnings } from "./disclosures";
import type { IntakeOverview } from "./useIntakeOverview";

const WAIT_FOR_RUN = "처리 작업이 완료되면 표시됩니다.";

export function IntakeCards({
  runId,
  overview,
  cardLayout,
  go,
}: {
  runId: string;
  overview: IntakeOverview;
  cardLayout: CardLayoutState;
  go: (collection: CollectionId, options?: { q?: string }) => void;
}) {
  const applySaved = useSearchState((s) => s.applySaved);
  const { collapsed, setCollapsed } = cardLayout;
  const {
    completed,
    summary,
    dashboard,
    notes,
    snapshot,
    runFinished,
    intake,
    caseDetail,
    counts,
    keywords,
  } = overview;
  const card = (id: CardId, meta: ReactNode, body: ReactNode) => (
    <Card
      id={id}
      title={CARD_TITLE[id]}
      meta={meta}
      collapsed={collapsed.includes(id)}
      onCollapsedChange={(value) => {
        setCollapsed(id, value);
        if (!value) emit(intakeCardOpened(runId, CARD_KIND[id] ?? "other"));
      }}
    >
      {body}
    </Card>
  );

  // WHY: a run without a case has no evidence list or case memo; 사건 정보 says how linking adds them.
  const linked = Boolean(intake.caseId);
  const casePending = snapshot.isPending || (linked && intake.detail.isPending);
  const noResults = useRunWithoutResults(runId);
  const unanalyzed = intake.problems.data?.unanalyzed;
  const disclosures = completed && summary.data ? disclosureItems(summary.data) : [];
  const toCheck = disclosures.filter((item) => item.tone === "warn").length;
  return (
    <div className="dash-grid">
      {card(
        "case-info",
        caseDetail ? caseDetail.case_number : undefined,
        casePending ? (
          <CardLoading />
        ) : snapshot.isError ? (
          <CardError error={snapshot.error} />
        ) : !linked ? (
          <NoCaseLink />
        ) : intake.detail.isError || !caseDetail ? (
          <CardError error={intake.detail.error} />
        ) : (
          <CaseInfoCard detail={caseDetail} />
        ),
      )}

      {linked
        ? card(
            "case-evidence",
            caseDetail
              ? `증거 ${caseDetail.evidence_count}건, 처리 작업 ${caseDetail.run_count}개`
              : undefined,
            casePending ? (
              <CardLoading />
            ) : intake.detail.isError || !caseDetail ? (
              <CardError error={intake.detail.error} />
            ) : (
              <CaseEvidenceCard detail={caseDetail} currentRunId={runId} />
            ),
          )
        : null}

      {card(
        "unanalyzed",
        unanalyzed && !noResults ? `${unanalyzed.total.toLocaleString("ko-KR")}건` : undefined,
        !runFinished ? (
          <CardEmpty title="분석 못 한 데이터">{WAIT_FOR_RUN}</CardEmpty>
        ) : noResults ? (
          <CardEmpty title="분석 못 한 데이터">
            처리가 실패해 세지 못했습니다. 아무것도 분석되지 않은 것으로 보세요.
          </CardEmpty>
        ) : intake.problems.isPending ? (
          <CardLoading />
        ) : intake.problems.isError || !intake.problems.data ? (
          <CardError error={intake.problems.error} />
        ) : (
          <UnanalyzedCard unanalyzed={unanalyzed ?? { total: 0, groups: [] }} />
        ),
      )}

      {card(
        "disclosures",
        toCheck ? `확인 필요 ${toCheck}` : undefined,
        !completed ? (
          <CardEmpty title="공개 사항">{WAIT_FOR_RUN}</CardEmpty>
        ) : summary.isPending ? (
          <CardLoading />
        ) : summary.isError ? (
          <CardError error={summary.error} />
        ) : (
          <DisclosuresCard items={disclosures} warnings={runWarnings(summary.data)} />
        ),
      )}

      {card(
        "evidence",
        dashboard.data?.evidence_source.name,
        dashboard.isPending ? (
          <CardLoading />
        ) : dashboard.isError || !dashboard.data ? (
          <CardError error={dashboard.error} />
        ) : (
          <EvidenceCard
            source={dashboard.data.evidence_source}
            counts={counts}
            onOpenFiles={() => go("files")}
          />
        ),
      )}

      {intake.caseId
        ? card(
            "case-memo",
            intake.notes.data ? `${intake.notes.data.count}건` : undefined,
            intake.notes.isPending ? (
              <CardLoading />
            ) : intake.notes.isError || !intake.notes.data ? (
              <CardError error={intake.notes.error} />
            ) : (
              <CaseMemoCard
                caseId={intake.caseId}
                examiner={caseDetail?.examiner ?? ""}
                notes={intake.notes.data}
              />
            ),
          )
        : null}

      {card(
        "notes",
        undefined,
        notes.isPending ? (
          <CardLoading />
        ) : notes.isError ? (
          <CardError error={notes.error} />
        ) : (
          <CaseNotesCard runId={runId} notes={notes.data} />
        ),
      )}

      {card(
        "keywords",
        keywords.length ? `${keywords.length}개` : undefined,
        !completed ? (
          <CardEmpty title="키워드 일치">{WAIT_FOR_RUN}</CardEmpty>
        ) : dashboard.isPending ? (
          <CardLoading />
        ) : (
          <KeywordCard
            runId={runId}
            rows={keywords}
            enabled={completed && !collapsed.includes("keywords")}
            onOpen={(row) => {
              if (row.savedSearch) applySaved(row.savedSearch, runId);
              go("search", { q: row.query });
            }}
          />
        ),
      )}
    </div>
  );
}
