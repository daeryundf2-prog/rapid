import { render } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { GridRow } from "../../../contracts/collection";
import { setCatalog } from "../../flags/catalog";
import { FALLBACK_CATALOG } from "../../flags/fallbackCatalog";
import { recordBanners } from "../../viewer/banners";
import { draftRow } from "../reportDraft";
import { kindColumn } from "./artifacts/kindColumn";
import { catalogColumn } from "./families";

const MODIFIED = "2021-05-01T00:00:00+00:00";
const row = (details: Record<string, unknown>): GridRow => ({
  ref: { collection: "artifacts", kind: "generic-documents", locator: "0" },
  title: "a.zip",
  sourcePath: "C:/a.zip",
  timestamp: null,
  artifactType: "archive-file-inventory",
  tags: [],
  rowKey: "0",
  provider: null,
  sha256: null,
  reviewStatus: null,
  fields: { details: { source_file_mtime: MODIFIED, source_path: "C:/a.zip", ...details } },
});
const COPY = row({});
const EVIDENCE = row({
  source_file_mtime_origin: "evidence",
  source_file_copy_mtime: "2026-01-01T00:00:00Z",
});

const COLUMNS = [
  catalogColumn({ key: "source_file_mtime", label: "파일 수정", format: "time", ts_kind: "modified" }),
  kindColumn({ header: "파일 수정", keys: ["source_file_mtime"], time: true }),
];

describe("a file time says whether it is that of the evidence", () => {
  afterEach(() => setCatalog(null));
  it.each(COLUMNS)("marks a copy's time in the cell and in the CSV of %#", (column) => {
    expect(column.header).toBe("파일 수정");
    const text = (item: GridRow) => render(<div>{column.render?.(item)}</div>).container.textContent;
    expect(text(COPY)).toContain("사본");
    expect(text(EVIDENCE)).toContain("2021-05-01");
    expect(text(EVIDENCE)).not.toContain("사본");
    expect(column.exportFormat?.(COPY)).toContain("(사본)");
    expect(column.exportFormat?.(EVIDENCE)).not.toContain("사본");
  });

  it.each([
    ["history_file_modified_at", {}, true],
    ["qmgr_file_modified_at", { timestamp_origin: "evidence" }, false],
    ["target_modified_at", {}, false],
    ["export_file_modified_at", { archive_entry_modified_at: "2021-05-01T00:00:00" }, false],
    ["System/TimeCreated", {}, false],
  ])("marks a row time that is the copy's (%s)", (timestamp_source, more, copied) => {
    const item = row({
      source_file_mtime: undefined,
      timestamp: MODIFIED,
      modified_at: MODIFIED,
      timestamp_source,
      ...more,
    });
    for (const key of ["timestamp", "modified_at"]) {
      const column = catalogColumn({ key, label: "시각", format: "time" });
      expect(column.exportFormat?.(item).includes("사본")).toBe(copied);
    }
    expect(recordBanners(item).some((banner) => banner.id === "acquisition-copy")).toBe(copied);
  });

  it("warns in the viewer and the report draft about a copy's time only", () => {
    setCatalog(FALLBACK_CATALOG);
    const warned = (item: GridRow) => recordBanners(item).some((banner) => banner.id === "acquisition-copy");
    expect([warned(COPY), warned(EVIDENCE)]).toEqual([true, false]);
    expect(draftRow(COPY, "r").time).toContain("(사본 기준)");
    expect(draftRow(EVIDENCE, "r").time).not.toContain("사본");
  });
});
