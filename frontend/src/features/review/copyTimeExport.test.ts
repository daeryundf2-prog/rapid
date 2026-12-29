import { beforeEach, describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { resetAppStore } from "../../state/store";
import { type FamilyCatalog, normalizeCatalog, setCatalog } from "../flags/catalog";
import fallbackJson from "../flags/families.fallback.json";
import { artifactColumnsForKind, artifactsCollection } from "../grid/columns/artifacts";
import { mixedSummaryColumns } from "../grid/columns/families";
import { filesCollection } from "../grid/columns/files";
import { reviewCollection } from "../grid/columns/review";
import type { ColumnSpec } from "../grid/types";
import { buildSelectionCsv } from "./csv";

function csvCells(rows: GridRow[], columns: readonly ColumnSpec[]) {
  const lines = buildSelectionCsv(rows, columns, null).replace("\ufeff", "").trimEnd().split("\r\n");
  const [header = [], ...body] = lines.map((line) => line.split(","));
  return { header, column: (name: string) => body.map((line) => line[header.indexOf(name)]) };
}

const file = (raw: Record<string, unknown>) => filesCollection.mapRow(raw, 0, { ref: { id: "files" } });
const COPY = file({
  path: "C:/x/a.txt",
  size: 1_234_567,
  modified_at: "2026-04-24T08:43:54Z",
  modified_at_origin: "acquisition-copy",
});
const OWN = file({
  path: "C:/x/b.txt",
  modified_at: "2020-01-01T00:00:00Z",
  fs_modified_at: "2020-01-01T00:00:00Z",
  modified_at_origin: "filesystem",
});

function openRun(run: { file_times_recorded?: boolean }) {
  resetAppStore({
    timezone: "Asia/Seoul",
    runs: [{ run_id: "r1", status: "completed", ...run }],
    route: { runId: "r1", collection: "artifacts" },
  });
}

describe("a copy's time in the selection CSV", () => {
  beforeEach(() => resetAppStore({ timezone: "Asia/Seoul" }));

  it("the file list says it in the heading and on every such row, like the screen", () => {
    const all = csvCells([COPY, COPY], filesCollection.columns);
    expect(all.column("수정 (모두 사본 시각)")).toEqual([
      "2026-04-24 17:43:54 KST (사본)",
      "2026-04-24 17:43:54 KST (사본)",
    ]);
    const some = csvCells([COPY, OWN], filesCollection.columns);
    expect(some.column("수정 (사본 시각 포함)")).toEqual([
      "2026-04-24 17:43:54 KST (사본)",
      "2020-01-01 09:00:00 KST",
    ]);
    expect(csvCells([OWN], filesCollection.columns).column("수정")).toEqual(["2020-01-01 09:00:00 KST"]);
  });

  it("keeps source digits on copy and evidence clocks", () => {
    const rows = ["1234560", "1234561", "1234562"].map((fraction, index) =>
      file({
        modified_at: `2026-01-03T01:02:03.${fraction}Z`,
        modified_at_origin: index === 0 ? "acquisition-copy" : "filesystem",
      }),
    );
    expect(csvCells(rows, filesCollection.columns).column("수정 (사본 시각 포함)")).toEqual([
      "2026-01-03 10:02:03.1234560 KST (사본)",
      "2026-01-03 10:02:03.1234561 KST",
      "2026-01-03 10:02:03.1234562 KST",
    ]);
  });

  it("the file list writes the exact size", () => {
    expect(csvCells([COPY], filesCollection.columns).column("크기")).toEqual(["1.2 MB (1234567 B)"]);
  });

  it("the review board says that a file's time is no event time", () => {
    const row = reviewCollection.mapRow(
      {
        _store: "case-db",
        target_type: "file_record",
        target_id: "7",
        file_modified_at: "2020-01-01T00:00:00Z",
      },
      0,
      { ref: { id: "review" } },
    );
    expect(csvCells([row], reviewCollection.columns).column("사건 시각")[0]).toMatch(/ \(파일 수정\)$/);
  });

  it("a list says of each file's time whether the evidence records it or it is that of the copy", () => {
    setCatalog(normalizeCatalog(fallbackJson) as FamilyCatalog, "server");
    const time = "2026-04-24T08:43:54Z";
    const row = (artifact_type: string, details: Record<string, unknown>) =>
      artifactsCollection.mapRow({ artifact_type, details }, 0, { ref: { id: "artifacts" } });
    const lists: Array<[string, string]> = [
      ["windows-system", "modified_at"],
      ["windows-filesystem", "modified_at"],
      ["windows-remote-access", "source_file_mtime"],
      ["media-image", "source_file_mtime"],
    ];
    for (const [kind, key] of lists) {
      const column = artifactColumnsForKind(kind).find((spec) => spec.fieldKeys?.[0] === key) as ColumnSpec;
      const read = (...rows: GridRow[]) => {
        const [heading, ...cells] = buildSelectionCsv(rows, [column], null)
          .split("\r\n")
          .filter(Boolean)
          .map((line) => line.split(",")[2]);
        return { heading, cells };
      };
      const own = row(kind, { [key]: time });
      const copy = row(kind, { [key]: time, [`${key}_origin`]: "acquisition-copy" });
      const unzoned = row(kind, { [key]: "2026-04-24T08:43:54", [`${key}_timezone`]: "local-unknown" });

      openRun({});
      expect(read(own).heading, kind).toBe("파일 수정 (모두 사본 시각)");
      expect(read(own).cells[0]).toMatch(/^2026-04-24 17:43:54.*\(사본\)$/);

      openRun({ file_times_recorded: true });
      expect(read(own).heading, kind).toBe("파일 수정");
      expect(read(own).cells[0]).not.toContain("사본");
      expect(read(own, copy).heading).toBe("파일 수정 (사본 시각 포함)");
      expect(read(copy).cells[0]).toMatch(/\(사본\)$/);
      expect(read(unzoned).cells[0]).toMatch(/^2026-04-24 08:43:54/);
    }
  });

  it("a row time that is the file's own is a copy's only where the row or the version says so", () => {
    setCatalog(normalizeCatalog(fallbackJson) as FamilyCatalog, "server");
    const time = artifactColumnsForKind(undefined).find((spec) => spec.id === "timestamp") as ColumnSpec;
    const shown = (details: Record<string, unknown>) => {
      const row = artifactsCollection.mapRow({ artifact_type: "mft-file", details }, 0, {
        ref: { id: "artifacts" },
      });
      return buildSelectionCsv([row], [time], null).split("\r\n")[1]?.split(",")[2];
    };
    openRun({ file_times_recorded: true });
    expect(shown({ modified_at: "2026-04-24T08:43:54Z" })).not.toContain("사본");
    expect(shown({ modified_at: "2026-04-24T08:43:54Z", modified_at_origin: "acquisition-copy" })).toMatch(
      /\(사본\)$/,
    );
    expect(shown({ modified_at: "2026-04-24T08:43:54", modified_at_timezone: "local-unknown" })).toMatch(
      /^2026-04-24 08:43:54/,
    );
  });

  it("the artifact list marks a row whose only time is the analysed file's own", () => {
    setCatalog(normalizeCatalog(fallbackJson) as FamilyCatalog, "server");
    const row = (artifact_type: string, details: Record<string, unknown>) =>
      artifactsCollection.mapRow({ artifact_type, details }, 0, { ref: { id: "artifacts" } });
    const copied = "2026-12-26T18:43:15Z";
    const time = artifactColumnsForKind(undefined).find((spec) => spec.id === "timestamp") as ColumnSpec;
    const shown = (of: GridRow) => buildSelectionCsv([of], [time], null).split("\r\n")[1]?.split(",")[2];
    const mft = row("mft-file", { modified_at: copied });
    expect(shown(mft)).toMatch(/^2026-12-27 03:43:15 .* \(사본\)$/);
    expect(time.headerNote?.([mft])).toBe("모두 사본 시각");
    expect(mixedSummaryColumns()[0]?.format?.(mft)).toMatch(/^사본 시각: 2026-12-27 03:43:15/);
    expect(shown(row("eventlog-file", { timestamp: copied, modified_at: copied }))).toMatch(/\(사본\)$/);
    const history = row("powershell-history-command", {
      timestamp: copied,
      timestamp_source: "history_file_modified_at",
    });
    expect(shown(history)).toMatch(/\(사본\)$/);
    const archive = row("archive-file-inventory", { source_file_mtime: copied });
    expect(mixedSummaryColumns()[0]?.format?.(archive)).toMatch(/^사본 시각: /);
    for (const own of [
      row("document-metadata-risk", { modified_at: copied }),
      row("windows-search-index-entry", { modified_at: copied }),
      row("uwp-package", { timestamp: copied, modified_at: copied, timestamp_kind: "folder-modified" }),
      row("mft-record", { timestamp: "2026-01-01T00:00:00Z", modified_at: copied }),
    ])
      expect(shown(own)).not.toContain("사본");
  });
});
