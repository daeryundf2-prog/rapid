import { describe, expect, it } from "vitest";
import type { ReviewCounts } from "../../api/caseDb";
import { disclosureItems } from "./disclosures";
import { formatDuration, reviewSummary } from "./model";
import { shareText } from "./overviewModel";

describe("headline numbers against the API data", () => {
  it("counts the stored not-relevant verdict as 제외, so the breakdown adds up to the total", () => {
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
    const { rows, total } = reviewSummary(review);
    const verdicts = rows.filter((row) => row.status && row.status !== "include-in-report");
    expect(verdicts.map((row) => row.count)).toEqual([4, 0, 4]);
    expect(verdicts.reduce((sum, row) => sum + row.count, 0)).toBe(total);
  });

  it("rounds a duration before splitting it, never 60초 or 60분", () => {
    expect(formatDuration(59_960)).toBe("1분 0초");
    expect(formatDuration(119_700)).toBe("2분 0초");
    expect(formatDuration(3_599_600)).toBe("1시간 0분");
    expect(formatDuration(5_399_000)).toBe("1시간 30분");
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
