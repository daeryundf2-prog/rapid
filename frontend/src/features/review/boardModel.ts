/**
 * WHY: the 검토 panel and the 보고 page read the server's verdict tallies (design review F12/F16): who set
 * each verdict (판정자 filter), what is in the report, what is 관련 있음 but left out, which decisions
 * carry no name, and how far the evidence hashes are verified.
 */

import { useQuery } from "@tanstack/react-query";
import { getReportSummary, type ReportSummary } from "../../api/caseDb";
import type { CaseEvidence } from "../../api/cases";
import type { ColumnFilter, GridRow } from "../../contracts/collection";
import { reviewCollection } from "../grid/columns/review";
import { reviewerLabel, UNNAMED_REVIEWER_LABEL } from "./author";

/** WHY: the summary's preview rows are mapped like the board's, so both show one verdict per artifact. */
export type ReportPreviewSummary = Omit<ReportSummary, "preview"> & { preview: GridRow[] };

/**
 * WHY: the 보고 page's tallies, export cap and first included rows come from one server SQLite read:
 * the page, the export dialog and the 검토 panel's left-out count share this one answer instead of
 * loading every mark. Keyed under "review-map" so every applied mark refreshes it.
 */
export function useReportSummary(runId: string | null) {
  return useQuery({
    queryKey: ["review-map", runId, "report-summary"],
    queryFn: async ({ signal }): Promise<ReportPreviewSummary> => {
      const summary = await getReportSummary(runId as string, signal);
      const rows = [
        ...summary.preview.marks.map((mark) => ({ ...mark, _store: "case-db" })),
        ...summary.preview.bookmarks.map((bookmark) => ({ ...bookmark, _store: "bookmarks" })),
      ];
      const preview = rows.map((raw, index) =>
        reviewCollection.mapRow(raw, index, { ref: { id: "review" } }),
      );
      return { ...summary, preview };
    },
    enabled: runId !== null,
    retry: false,
    staleTime: 30_000,
  });
}

/** 판정자 column filter (URL `cf=reviewer:<name>`): rows whose verdict that reviewer set ("이름 없음" included). */
export function reviewerFilter(label: string): ColumnFilter[] {
  return [{ col: "reviewer", op: ":", value: label }];
}

/** 보고서 column filter: rows left out of the report (with `status=relevant`: 관련 있음 중 미포함). */
export const NOT_IN_REPORT_FILTER: ColumnFilter[] = [{ col: "report", op: ":", value: "미포함" }];

/** WHY: people who set the case's verdicts (P2-1: not whoever last wrote a note) with their counts, from the
 * server tally (`report-summary` `reviewers`), under the board's 판정자 labels; most first, "이름 없음" last. */
export function reviewerCounts(
  tally: ReadonlyArray<{ reviewer: string; count: number }>,
): Array<{ label: string; count: number }> {
  const counts = new Map<string, number>();
  for (const { reviewer, count } of tally) {
    const label = reviewerLabel(reviewer);
    counts.set(label, (counts.get(label) ?? 0) + count);
  }
  return [...counts.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => {
      if (a.label === UNNAMED_REVIEWER_LABEL) return 1;
      if (b.label === UNNAMED_REVIEWER_LABEL) return -1;
      return b.count - a.count || a.label.localeCompare(b.label, "ko");
    });
}

export interface HashCheck {
  total: number;
  /** Hash compared with the expected value and equal. */
  matched: number;
  /** Compared and different, or the hashing failed. */
  broken: number;
  /** Everything else: only computed (nothing to compare with), not computed, interrupted, running. */
  unverified: number;
}

/** Evidence hash state of the run's case (`GET /api/cases/{id}` hash_status per evidence). */
export function hashCheck(evidence: readonly Pick<CaseEvidence, "hash_status">[]): HashCheck {
  let matched = 0;
  let broken = 0;
  for (const item of evidence) {
    if (item.hash_status === "matched") matched += 1;
    else if (item.hash_status === "mismatched" || item.hash_status === "failed") broken += 1;
  }
  return { total: evidence.length, matched, broken, unverified: evidence.length - matched - broken };
}
