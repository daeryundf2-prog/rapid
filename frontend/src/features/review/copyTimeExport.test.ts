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

  it("system and file system lists name the analysed copy in the heading", () => {
    for (const kind of ["windows-system", "windows-filesystem"]) {
      const column = artifactColumnsForKind(kind).find((spec) => spec.fieldKeys?.[0] === "modified_at");
      expect(column?.header, kind).toBe("파일 수정(사본 기준)");
    }
    const remote = artifactColumnsForKind("windows-remote-access");
    expect(remote.find((spec) => spec.fieldKeys?.[0] === "source_file_mtime")?.header).toBe(
      "파일 수정(사본 기준)",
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
