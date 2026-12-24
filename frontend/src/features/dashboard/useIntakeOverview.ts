import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { getReviewMap } from "../../api/caseDb";
import { isRunActive } from "../../state/slices/runs";
import { useRunCaseLink } from "../case/caseLink";
import { runSeal } from "../case/integrity";
import { reviewMapKey } from "../grid/reviewMap";
import { useTreeState } from "../tree/useTreeModel";
import { useCaseIntakeData } from "./caseCards";
import { keywordRows } from "./model";
import { questionCards, todoItems } from "./overviewModel";
import { useDashboardData } from "./useDashboardData";

export function useIntakeOverview(runId: string) {
  const data = useDashboardData(runId);
  const { detail, completed, summary, saved, dashboard } = data;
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
  const treeState = useTreeState(runId);

  const counts = summary.data?.summary?.counts;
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

  const known = (query: { data?: unknown; isError: boolean }) => query.data !== undefined || query.isError;
  const todoReady =
    runFinished &&
    known(intake.problems) &&
    (!completed || (known(marks) && known(summary))) &&
    known(snapshot) &&
    (!intake.caseId || known(intake.detail));
  const todoFailures = [
    snapshot.isError ? "케이스 연결" : "",
    intake.detail.isError ? "증거 해시" : "",
    intake.problems.isError ? "처리 문제" : "",
    summary.isError ? "지표 후보" : "",
    marks.isError ? "판정 목록" : "",
  ].filter(Boolean);

  return {
    ...data,
    snapshot,
    runFinished,
    intake,
    caseDetail,
    counts,
    keywords,
    seal,
    todo,
    todoReady,
    todoFailures,
    cards,
  };
}

export type IntakeOverview = ReturnType<typeof useIntakeOverview>;
