import { describe, expect, it } from "vitest";
import type { ReviewCounts } from "../../api/caseDb";
import { reviewCount } from "../tree/model";
import { disclosureItems } from "./disclosures";
import { shareText } from "./overviewModel";

describe("headline numbers against the API data", () => {
  it("counts the stored not-relevant verdict as 제외", () => {
    // WHY: evidence verdicts, source REVIEW_STATUSES of rapidtriage/core/case.py; toReviewStatus shows both as 제외.
    const review: ReviewCounts = {
      run_id: "r1",
      database: "/o/case.db",
      case_id: "run-r1",
      exists: true,
      by_status: { relevant: 4, excluded: 1, "not-relevant": 3 },
      include_in_report: 0,
      case_json: { bookmarks: 0, include_in_report: 0 },
      report_candidates: 0,
    };
    const verdicts = (["relevant", "needs-review", "excluded"] as const).map((status) =>
      reviewCount(review, status),
    );
    expect(verdicts).toEqual([4, 0, 4]);
  });

  it("never rounds a part to nothing or to everything", () => {
    expect(shareText(1, 100_000)).toBe("1% 미만");
    expect(shareText(99_999, 100_000)).toBe("99% 초과");
    expect(shareText(6, 9)).toBe("67%");
    expect(shareText(9, 9)).toBe("100%");
    expect(shareText(0, 0)).toBe("0%");
  });

  it("says that tools and limits were not recorded instead of 없음", () => {
    const text = (disclosures: Record<string, unknown>, id: string) =>
      disclosureItems({ disclosures: { timeline_excluded: {}, ...disclosures } }).find(
        (item) => item.id === id,
      )?.text;
    expect(text({}, "missing-tools")).toBe("확인 기록 없음");
    expect(text({}, "caps")).toBe("기록 없음");
    expect(text({ missing_tools: {} }, "missing-tools")).toBe("없음");
    expect(text({ caps: {} }, "caps")).toBe("적용된 단계 없음");
  });
});
