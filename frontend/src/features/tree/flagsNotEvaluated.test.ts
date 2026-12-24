import { describe, expect, it } from "vitest";
import type { RunTree } from "../../api/runs";
import { normalizeCatalog } from "../flags/catalog";
import { flagsSectionNode, treeFlagsSection } from "./model/flags";

describe("특이사항 rules that judged nothing (/tree flags.not_evaluated)", () => {
  const tree = (extra: Record<string, unknown>) =>
    ({
      run_id: "r1",
      flags: { total: 0, by_grade: { A: 0, B: 0, C: 0 }, by_rule: {}, policy_absences: [], ...extra },
    }) as unknown as RunTree;

  it("lists them with the reason and keeps them out of the total", () => {
    const data = tree({
      not_evaluated: [
        {
          id: "media.thumb_mismatch",
          label: "썸네일 불일치",
          grade: "B",
          reason: "unsupported",
          reason_ko: "이 값을 읽는 수집기가 없습니다",
        },
      ],
    });
    const node = flagsSectionNode(data);
    const missing = node.children?.find((child) => child.id === "flags:not-evaluated");
    expect(node.count).toBe(0);
    expect(missing?.count).toBe(1);
    expect(missing?.children?.[0]).toMatchObject({
      label: "썸네일 불일치",
      disabledReason: "판정하지 않음: 이 값을 읽는 수집기가 없습니다",
    });
  });

  it("states the times no incident window can decide", () => {
    expect(treeFlagsSection(tree({ zone_undetermined_times: 20 }))?.zoneUndetermined).toBe(20);
    expect(treeFlagsSection(tree({ zone_undetermined_times: 0 }))?.zoneUndetermined).toBeUndefined();
  });

  it("claims nothing for a flag set that does not record them", () => {
    expect(treeFlagsSection(tree({ not_evaluated: null }))?.notEvaluated).toBeUndefined();
  });

  it("keeps the catalogue status of a rule no collector feeds", () => {
    const rule = (status: string) => ({ id: `x.${status}`, grade: "C", label_ko: status, status });
    const catalog = normalizeCatalog({
      version: "t",
      families: [{ id: "x", types: ["x"] }],
      rules: [rule("unsupported"), rule("provisional"), rule("verified")],
    });
    expect(catalog?.rules.map((entry) => entry.status)).toEqual(["unsupported", "provisional", "verified"]);
  });
});
