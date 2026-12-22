import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { getReviewMap } from "../../api/caseDb";
import { isRunActive } from "../../state/slices/runs";
import { useRunCaseLink } from "../case/caseLink";
import { runSeal } from "../case/integrity";
import { reviewMapKey } from "../grid/reviewMap";
import { useTreeState } from "../tree/useTreeModel";
import { useCaseIntakeData } from "./caseCards";
import { emptyFamilies } from "./familyModel";
import { categoryBars, keywordRows, reviewSummary } from "./model";
import { questionCards, todoItems } from "./overviewModel";
import { useDashboardData } from "./useDashboardData";

/** Everything the 접수 dashboard reads for a run, and what it derives from it (to-dos, cards, seal). */
export function useIntakeOverview(runId: string) {
  const data = useDashboardData(runId);
  const { detail, completed, summary, tree, review, saved, dashboard } = data;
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

  const known = (query: { data?: unknown; isError: boolean }) => query.data !== undefined || query.isError;
  const todoReady =
    runFinished &&
    known(intake.problems) &&
    (!completed || (known(marks) && known(summary))) &&
    known(snapshot) &&
    (!intake.caseId || known(intake.detail));

  return {
    ...data,
    snapshot,
    runFinished,
    intake,
    caseDetail,
    marks,
    empty,
    counts,
    categories,
    reviewRows,
    keywords,
    seal,
    todo,
    todoReady,
    cards,
  };
}

export type IntakeOverview = ReturnType<typeof useIntakeOverview>;
