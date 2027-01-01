import type { ReactNode } from "react";
import type { CollectionId } from "../../contracts/collection";
import { useRunWithoutResults } from "../../state/hooks";
import { emit, intakeCardOpened } from "../../telemetry/telemetry";
import { useCaseDialogs } from "../case/dialogs";
import { useSearchState } from "../case/searchState";
import { Card, CardEmpty, CardError, type CardLayoutState, CardLoading } from "./Card";
import { CARD_KIND, CARD_TITLE, type CardId } from "./cardCatalog";
import { CaseNotesCard, EvidenceCard, KeywordCard } from "./cards";
import { CaseEvidenceCard, CaseInfoCard, CaseMemoCard, NoCaseLink, UnanalyzedCard } from "./caseCards";
import { PcInfoCard } from "./PcInfoCard";
import type { IntakeOverview } from "./useIntakeOverview";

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
  const openDialog = useCaseDialogs((s) => s.openDialog);
  const { collapsed, setCollapsed } = cardLayout;
  const { completed, dashboard, notes, snapshot, runFinished, intake, caseDetail, counts, keywords } =
    overview;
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
  const processPartition = (startSector: number | null) => {
    const form = {
      partitionSector: String(startSector),
      ...(dashboard.data?.profile.mode ? { mode: dashboard.data.profile.mode } : {}),
    };
    const evidence = caseDetail?.evidence.find((item) => item.runs.some((run) => run.run_id === runId));
    if (caseDetail && evidence) {
      openDialog("run-add", { caseId: caseDetail.case_id, evidenceCitationId: evidence.citation_id, form });
    } else {
      openDialog("run", { form: { ...form, root: dashboard.data?.evidence_source.path ?? "" } });
    }
  };
  const unanalyzed = intake.problems.data?.unanalyzed;
  return (
    <div className="dash-grid">
      {card(
        "case-info",
        undefined,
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

      {runFinished && !noResults
        ? card("pc-info", undefined, <PcInfoCard runId={runId} enabled={!collapsed.includes("pc-info")} />)
        : null}

      {runFinished
        ? card(
            "unanalyzed",
            unanalyzed && !noResults ? `${unanalyzed.total.toLocaleString("ko-KR")}건` : undefined,
            noResults ? (
              <CardEmpty>처리가 끝나지 않아 세지 못했습니다. 아무것도 분석되지 않은 것으로 보세요.</CardEmpty>
            ) : intake.problems.isPending ? (
              <CardLoading />
            ) : intake.problems.isError || !intake.problems.data ? (
              <CardError error={intake.problems.error} />
            ) : (
              <UnanalyzedCard unanalyzed={unanalyzed ?? { total: 0, groups: [] }} />
            ),
          )
        : null}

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
            onProcess={(partition) => processPartition(partition.start_sector)}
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
          <CardEmpty>끝까지 처리된 작업에서만 셉니다.</CardEmpty>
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
