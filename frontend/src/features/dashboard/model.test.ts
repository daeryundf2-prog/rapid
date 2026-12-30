import { describe, expect, it } from "vitest";
import { normalizeDashboard } from "../../api/dashboard";
import { keywordRows } from "./model";

describe("keywordRows", () => {
  it("lists run-profile keywords then saved searches, skipping duplicates and empty searches", () => {
    const rows = keywordRows(
      ["fraud", "이면 계약", "fraud", " "],
      [
        { name: "계좌", keywords: ["bank", "account"] },
        { name: "빈 검색", keywords: [] },
      ],
    );
    expect(rows.map((r) => [r.label, r.query, r.counted, r.source])).toEqual([
      ["fraud", "fraud", "fraud", "profile"],
      ["이면 계약", '"이면 계약"', "이면 계약", "profile"],
      ["계좌", "bank account", "bank account", "saved"],
    ]);
    expect(rows[2]?.savedSearch?.name).toBe("계좌");
  });
});

describe("normalizeDashboard", () => {
  it("fills missing blocks so cards never read through undefined", () => {
    const empty = normalizeDashboard("r1", {});
    expect(empty.profile.keywords).toEqual([]);
    expect(empty.evidence_source.partitions).toEqual([]);
    expect(empty.exports).toEqual([]);
    expect(empty.run_id).toBe("r1");
  });
});
