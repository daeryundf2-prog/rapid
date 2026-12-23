import { describe, expect, it } from "vitest";
import { normalizeDashboard } from "../../api/dashboard";
import { keywordRows } from "./model";

describe("keywordRows", () => {
  it("lists run-profile keywords then saved searches, skipping duplicates and empty searches", () => {
    const rows = keywordRows(
      ["fraud", "invoice", "fraud", " "],
      [
        { name: "계좌", keywords: ["bank", "account"] },
        { name: "빈 검색", keywords: [] },
      ],
    );
    expect(rows.map((r) => [r.label, r.query, r.source])).toEqual([
      ["fraud", "fraud", "profile"],
      ["invoice", "invoice", "profile"],
      ["계좌", "bank account", "saved"],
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
