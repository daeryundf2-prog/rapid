import { describe, expect, it } from "vitest";
import type { RunTree } from "../../api/runs";
import { flagsSectionNode } from "./model/flags";
import { findTreeNode } from "./model/questions";

const TOOL = "antiforensics.tool_present";
const root = flagsSectionNode({
  run_id: "r1",
  flags: {
    total: 21,
    by_grade: { A: 1, B: 20, C: 0 },
    by_grade_list: { artifacts: { A: 1, B: 18, C: 0 }, "files:inventory": { A: 0, B: 2, C: 0 } },
    by_rule: [
      { id: TOOL, grade: "B", count: 20, rows: { artifacts: 18, "files:inventory": 2 } },
      { id: "x.only_files", grade: "B", count: 2, rows: { "files:candidates": 2 } },
    ],
  },
} as unknown as RunTree);
const node = (id: string) => findTreeNode([root], id);

describe("flagged files in the 특이사항 section", () => {
  it("counts artifact rows on the nodes that open the artifact list", () => {
    expect(root.count).toBe(21);
    expect(node("flags:grade:B")).toMatchObject({ count: 19, target: { collection: "artifacts" } });
    expect(node(`flags:rule:${TOOL}`)).toMatchObject({ count: 18, target: { flags: [TOOL] } });
  });

  it("gives flagged files a node that opens the file list holding them", () => {
    expect(node(`flags:rule:${TOOL}:files:inventory`)).toMatchObject({
      count: 2,
      target: { collection: "files", category: "inventory", flags: [TOOL] },
    });
    expect(node("flags:rule:x.only_files:files:candidates")).toMatchObject({
      count: 2,
      target: { collection: "files", flags: ["x.only_files"] },
    });
    expect(node("flags:rule:x.only_files")).toBeUndefined();
    expect(node("flags:grade:C:files:inventory")).toMatchObject({
      count: 2,
      target: { collection: "files", category: "inventory", flagGrade: "C" },
    });
  });
});
