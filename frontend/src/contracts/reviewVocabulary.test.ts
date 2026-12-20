import { describe, expect, it } from "vitest";
import contract from "../../../rapidtriage/core/review_vocabulary.json";
import { toReviewStatus } from "../features/grid/columns/common";
import { DEFAULT_REVIEWER, reviewerLabel, UNNAMED_REVIEWER_LABEL } from "../features/review/author";
import { UNNAMED_REVIEWERS, VERDICT_SHOWN_AS } from "./reviewVocabulary";

describe("review vocabulary contract (rapidtriage/core/review_vocabulary.json)", () => {
  it("is the console's vocabulary", () => {
    expect(Object.fromEntries(VERDICT_SHOWN_AS)).toEqual(contract.verdict_statuses);
    expect([...UNNAMED_REVIEWERS].sort()).toEqual([...contract.unnamed_reviewers].sort());
  });

  it("toReviewStatus reads every contract status as its console verdict", () => {
    for (const [stored, shown] of Object.entries(contract.verdict_statuses)) {
      expect(toReviewStatus(stored)).toBe(shown);
    }
    expect(toReviewStatus("unreviewed")).toBeNull();
    expect(toReviewStatus("unreviewed", true)).toBe("include-in-report");
  });

  it("reviewerLabel names nobody for every contract unnamed value", () => {
    for (const value of contract.unnamed_reviewers) {
      expect(reviewerLabel(value)).toBe(UNNAMED_REVIEWER_LABEL);
      expect(reviewerLabel(` ${value} `)).toBe(UNNAMED_REVIEWER_LABEL);
    }
    expect(contract.unnamed_reviewers).toContain(DEFAULT_REVIEWER);
    expect(reviewerLabel("kim")).toBe("kim");
  });
});
