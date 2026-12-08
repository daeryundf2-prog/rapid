import { describe, expect, it } from "vitest";

import { artifactTypeFamily, TYPE_FAMILY_COLUMNS } from "./artifacts";

describe("설치 프로그램 (installed-program-summary) grid columns", () => {
  it("resolves to its own type family", () => {
    expect(artifactTypeFamily(["installed-program-summary"])).toBe("installed-program-summary");
  });

  it("matches rapidtriage/artifacts/windows/installed_programs.py InstalledProgramRow.as_dict() keys", () => {
    const family = TYPE_FAMILY_COLUMNS["installed-program-summary"];
    expect(family?.types).toEqual(["installed-program-summary"]);
    const keys = family?.columns.map((c) => c.keys[0]);
    expect(keys).toEqual([
      "name",
      "risk_tags",
      "category",
      "status",
      "install_time",
      "uninstall_time",
      "last_run",
      "run_count",
      "publisher",
      "linked_trace_count",
      "is_system_component",
    ]);
  });

  it("risk_tags and linked_trace_count read as an unsortable list / a number", () => {
    const columns = TYPE_FAMILY_COLUMNS["installed-program-summary"]?.columns ?? [];
    const riskTags = columns.find((c) => c.keys[0] === "risk_tags");
    const runCount = columns.find((c) => c.keys[0] === "run_count");
    expect(riskTags?.list).toBe(true);
    expect(runCount?.number).toBe(true);
  });
});
