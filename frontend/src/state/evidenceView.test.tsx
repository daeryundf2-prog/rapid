import { cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { kindColumn } from "../features/grid/columns/artifacts/kindColumn";
import { col, makeRow } from "../features/grid/columns/common";
import { catalogColumn } from "../features/grid/columns/families";
import { pathCell } from "../features/grid/columns/PathCell";
import { evidencePath, evidenceView, recoveredName, storedPathText } from "../utils/evidencePath";
import { shownName, shownPath, shownValue, storedText, useEvidenceViews } from "./evidenceView";
import { resetAppStore } from "./store";

// WHY: the cases of tests/test_evidence_display.py, so that reports and the console name the same evidence alike.
const ROOT = "D:\\out\\_disk_image\\filesystem";
const image = evidenceView({
  evidence: "kim.dd",
  roots: [ROOT],
  extracted: true,
  recovered: {
    "Users/kim/Documents/": ["30-퇴사 전 정리.docx"],
    "Users/kim/": [["31-a_b.txt", "a?b.txt"]],
    "": [["149-record-149", "(이름 없는 MFT 레코드 149)"]],
  },
});

describe("evidence path rule", () => {
  it.each([
    ["\\Users\\kim\\견적서.docx", "kim.dd › \\Users\\kim\\견적서.docx"],
    ["\\_deleted_mft\\30-퇴사 전 정리.docx", "kim.dd › \\Users\\kim\\Documents\\퇴사 전 정리.docx"],
    ["\\_deleted_mft\\31-a_b.txt", "kim.dd › \\Users\\kim\\a?b.txt"],
    ["\\_deleted_mft\\149-record-149", "kim.dd › \\(이름 없는 MFT 레코드 149)"],
    ["\\_deleted_mft\\99-x.txt", "kim.dd › \\(삭제 전 위치 기록 없음)\\x.txt"],
    ["\\Users\\kim\\run.exe:Zone.Identifier", "kim.dd › \\Users\\kim\\run.exe:Zone.Identifier"],
    ["\\Users\\kim\\a.zip::b/c.docx", "kim.dd › \\Users\\kim\\a.zip › b/c.docx"],
    ["", "kim.dd"],
  ])("shows %s as %s", (stored, shown) => {
    expect(evidencePath(ROOT + stored, image)).toBe(shown);
    expect(evidencePath((ROOT + stored).toUpperCase().replace(stored.toUpperCase(), stored), image)).toBe(
      shown,
    );
    if (stored) expect(evidencePath(stored, image)).toBe(shown);
  });

  it("does not say that a location was never recorded when the recovery log is damaged", () => {
    const paths = {
      evidence: "kim.dd",
      roots: [ROOT],
      extracted: true,
      recovered: { "Users/": ["3-a.txt"] },
    };
    const damaged = evidenceView({ ...paths, recovery_log_issues: { "deleted_files.jsonl": [3] } });
    expect(evidencePath(`${ROOT}\\_deleted_mft\\99-x.txt`, damaged)).toBe(
      "kim.dd › \\(삭제 전 위치 확인 불가, 복구 기록 일부 손상)\\x.txt",
    );
    expect(evidencePath(`${ROOT}\\_deleted_mft\\3-a.txt`, damaged)).toBe("kim.dd › \\Users\\a.txt");
  });

  it("leaves paths outside the evidence as they are", () => {
    for (const path of [`${ROOT}2\\a.txt`, "D:\\out\\report.html", "\\\\server\\share\\a", "a.txt"])
      expect(evidencePath(path, image)).toBe(path);
    expect(evidencePath(`${ROOT}\\a.txt`, undefined)).toBe(`${ROOT}\\a.txt`);
  });

  it("keeps literal sweep folder names in directory evidence", () => {
    const view = { ...image, extracted: false };
    expect(recoveredName(`${ROOT}\\_deleted_mft\\30-plan.docx`, view)).toBeNull();
    expect(evidencePath(`${ROOT}\\_deleted_mft\\30-plan.docx`, view)).toContain(
      "\\_deleted_mft\\30-plan.docx",
    );
  });

  it("names only recovered files anew", () => {
    expect(recoveredName(`${ROOT}\\_deleted_mft\\30-퇴사 전 정리.docx`, image)).toBe("퇴사 전 정리.docx");
    expect(recoveredName(`${ROOT}\\Users\\30-계획.docx`, image)).toBeNull();
  });

  it("finds the stored rows by the text it shows", () => {
    const stored = `${ROOT}\\Users\\kim\\a.zip::b/c.docx`;
    expect(stored).toContain(storedPathText(evidencePath(stored, image), image));
    const recovered = `${ROOT}\\_deleted_mft\\30-퇴사 전 정리.docx`;
    expect(recovered).toContain(storedPathText(evidencePath(recovered, image), image));
    expect(storedPathText("invoice", image)).toBe("invoice");
  });
});

describe("paths of the open run", () => {
  beforeEach(() => {
    resetAppStore({ route: { runId: "r1", collection: "files" } });
    useEvidenceViews.setState({ r1: image });
  });
  afterEach(() => {
    cleanup();
    useEvidenceViews.setState({}, true);
    resetAppStore();
  });

  it("the 경로 cell draws, explains and copies the path inside the evidence", () => {
    const stored = `${ROOT}\\_deleted_mft\\30-퇴사 전 정리.docx`;
    const shown = "kim.dd › \\Users\\kim\\Documents\\퇴사 전 정리.docx";
    const cell = render(pathCell(stored)).container.querySelector(".mid-path") as HTMLElement;
    expect(cell.textContent).toBe(shown);
    expect(cell.title).toBe(shown);
    const spec = col.path();
    expect(spec.value({ sourcePath: stored } as Parameters<typeof spec.value>[0])).toBe(shown);
  });

  it("only a place in the extracted evidence changes in a record value", () => {
    expect(shownValue(`${ROOT}\\a.txt`)).toBe("kim.dd › \\a.txt");
    expect(shownValue("\\Device\\HarddiskVolume3\\a.exe")).toBe("\\Device\\HarddiskVolume3\\a.exe");
    expect(shownValue(["x", `${ROOT}\\a.txt`])).toBe("x, kim.dd › \\a.txt");
    expect(shownValue(3)).toBe("3");
  });

  it("the selection CSV writes a record path whole and names it like the cell", () => {
    const folder = "가".repeat(400);
    const row = makeRow(
      { collection: "artifacts", locator: "/artifacts/0" },
      { title: "x" },
      { details: { target_path: `${ROOT}\\${folder}\\a.txt` } },
    );
    for (const spec of [
      kindColumn({ keys: ["target_path"], header: "대상" }),
      catalogColumn({ key: "target_path", label: "대상", format: "path" }),
    ])
      expect(spec.exportFormat?.(row)).toBe(`kim.dd › \\${folder}\\a.txt`);
  });

  it("a title taken from the file name gets the original name, any other title stays", () => {
    const stored = `${ROOT}\\_deleted_mft\\30-퇴사 전 정리.docx`;
    expect(shownName("30-퇴사 전 정리.docx", stored)).toBe("퇴사 전 정리.docx");
    expect(shownName("영업 비밀", stored)).toBe("영업 비밀");
    expect(storedText(shownPath(stored))).toBe("퇴사 전 정리.docx");
    expect(shownPath(stored, "another-run")).toBe(stored);
  });
});
