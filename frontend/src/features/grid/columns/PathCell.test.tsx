// WHY: the 경로 cell draws the path inside the evidence while the analysis PC's full path stays the tooltip (chain of custody).
import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { RunWithProgress } from "../../../api/runsProgress";
import { resetAppStore } from "../../../state/store";
import { evidencePath } from "../../../utils/pathDisplay";
import { col } from "./common";
import { pathCell } from "./PathCell";

const ROOT = "/Users/me/work/audit/corpus/C";
const FULL = `${ROOT}/Users/alice/Documents/report.docx`;

afterEach(() => {
  cleanup();
  resetAppStore();
});

describe("evidence path (경로 열을 증거 기준으로)", () => {
  it("drops the analysis PC prefix and reads a drive-letter root folder as the drive", () => {
    expect(evidencePath(FULL, ROOT)).toBe("C:\\Users\\alice\\Documents\\report.docx");
    expect(evidencePath(FULL, `${ROOT}/`)).toBe("C:\\Users\\alice\\Documents\\report.docx");
    expect(evidencePath("D:\\cases\\c\\Windows\\System32\\x.dll", "D:\\cases\\C")).toBe(
      "C:\\Windows\\System32\\x.dll",
    );
  });

  it("keeps the root folder name for other roots and leaves paths outside the root as written", () => {
    expect(evidencePath("/mnt/ev/collection/Users/bob/a.txt", "/mnt/ev/collection")).toBe(
      "collection/Users/bob/a.txt",
    );
    expect(evidencePath("/tmp/out/files-extract/a.txt", ROOT)).toBe("/tmp/out/files-extract/a.txt");
    // WHY: a sibling folder sharing the root's prefix is not under the evidence root.
    expect(evidencePath(`${ROOT}2/Users/a.txt`, ROOT)).toBe(`${ROOT}2/Users/a.txt`);
    expect(evidencePath(ROOT, ROOT)).toBe(ROOT);
    expect(evidencePath(FULL, undefined)).toBe(FULL);
    expect(evidencePath(FULL, "")).toBe(FULL);
    // WHY: POSIX evidence paths are case-sensitive, so a different case does not match.
    expect(evidencePath(FULL.toLowerCase(), ROOT)).toBe(FULL.toLowerCase());
  });

  it("draws the evidence path in the grid cell; the tooltip and the column value stay the full path", () => {
    resetAppStore({
      route: { runId: "r1", collection: "timeline" },
      runs: [{ run_id: "r1", status: "completed", request: { root: ROOT } } as RunWithProgress],
    });
    const { container } = render(<>{pathCell(FULL)}</>);
    const cell = container.querySelector(".mid-path") as HTMLElement;
    expect(cell.textContent).toBe("C:\\Users\\alice\\Documents\\report.docx");
    expect(cell.title).toBe(FULL);
    const spec = col.path();
    const row = { sourcePath: FULL } as Parameters<typeof spec.value>[0];
    expect(spec.value(row)).toBe(FULL);
  });

  it("draws the path as written when no run is open", () => {
    const { container } = render(<>{pathCell(FULL)}</>);
    expect(container.querySelector(".mid-path")?.textContent).toBe(FULL);
  });
});
