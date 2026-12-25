import { describe, expect, it } from "vitest";
import { INSTALLED_PROGRAMS_COLUMNS, type InstalledProgramRow } from "./installedProgramsColumns";

describe("설치 프로그램 (installed-programs) pane columns", () => {
  it("matches core/installed_programs.py InstalledProgramRow.as_dict() keys", () => {
    const ids = INSTALLED_PROGRAMS_COLUMNS.map((c) => c.id);
    expect(ids).toEqual([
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
    ]);
  });

  it("marks a recorded date without a time, which no zone applies to", () => {
    const time = INSTALLED_PROGRAMS_COLUMNS.find((c) => c.id === "install_time");
    const at = (install_time: string) => time?.text({ install_time } as InstalledProgramRow, "Asia/Seoul");
    expect(at("08/27/2004")).toBe("08/27/2004 (날짜만 기록됨)");
    expect(at("2004-08-27")).toBe("2004-08-27 (날짜만 기록됨)");
    expect(at("2004-08-27T15:46:04Z")).toBe("2004-08-28 00:46:04 KST");
    expect(at("")).toBe("");
  });

  it("formats risk_tags as a joined list and run_count as a plain number", () => {
    const riskTags = INSTALLED_PROGRAMS_COLUMNS.find((c) => c.id === "risk_tags");
    const runCount = INSTALLED_PROGRAMS_COLUMNS.find((c) => c.id === "run_count");
    const row = {
      name: "AnyDesk",
      publisher: "AnyDesk Software GmbH",
      category: "기타",
      status: "설치됨",
      install_time: "",
      uninstall_time: "",
      last_run: "",
      run_count: 3,
      risk_tags: ["외부 접속·파일 전송 가능"],
      is_system_component: false,
      linked_trace_count: 1,
      match_basis: "exact-path",
    };
    expect(riskTags?.text(row, "UTC")).toBe("외부 접속·파일 전송 가능");
    expect(runCount?.text(row, "UTC")).toBe("3");
    expect(runCount?.number).toBe(true);
  });
});
