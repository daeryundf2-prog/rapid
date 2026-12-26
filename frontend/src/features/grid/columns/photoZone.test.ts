import { beforeEach, describe, expect, it } from "vitest";
import type { GridRow } from "../../../contracts/collection";
import { resetAppStore } from "../../../state/store";
import { matchesColumnFilter } from "../../filters/columnFilters";
import { type FamilyCatalog, normalizeCatalog, setCatalog } from "../../flags/catalog";
import fallbackJson from "../../flags/families.fallback.json";
import { buildSelectionCsv } from "../../review/csv";
import type { ColumnSpec } from "../types";
import { artifactColumnsForKind, artifactsCollection } from "./artifacts";
import { mixedSummaryColumns } from "./families";

const WRITTEN = "2026:04:24 09:30:00";
const ZONED = {
  exif_datetime_original: WRITTEN,
  timestamp: "2026-04-24T09:30:00.25+09:00",
  timestamp_kind: "exif-datetime-original",
  timestamp_timezone: "+09:00",
};
const UNZONED = {
  exif_datetime_original: WRITTEN,
  timestamp: "2026-04-24T09:30:00",
  timestamp_kind: "exif-datetime-original",
  timestamp_timezone: "exif-local",
};

function photo(details: Record<string, unknown>): GridRow {
  return artifactsCollection.mapRow({ artifact_type: "media-image", path: "C:/a.jpg", details }, 0, {
    ref: { id: "artifacts", kind: "media-image" },
  });
}

function taken(): ColumnSpec {
  const column = artifactColumnsForKind("media-image").find(
    (spec) => spec.fieldKeys?.[0] === "exif_datetime_original",
  );
  if (!column) throw new Error("the photo list has no capture time");
  return column;
}

describe("capture time of a photo", () => {
  beforeEach(() => {
    setCatalog(normalizeCatalog(fallbackJson) as FamilyCatalog, "server");
    resetAppStore({ timezone: "Asia/Seoul" });
  });

  it("reads in the display zone when the photo records its own", () => {
    expect(taken().format?.(photo(ZONED))).toBe("2026-04-24 09:30:00 KST");
    resetAppStore({ timezone: "utc" });
    expect(taken().format?.(photo(ZONED))).toBe("2026-04-24 00:30:00 UTC");
    const summary = mixedSummaryColumns().find((spec) => spec.id === "sum:time");
    expect(summary?.format?.(photo(ZONED))).toMatch(/: 2026-04-24 00:30:00 UTC$/);
  });

  it("stays a clock of unknown zone when the photo records none", () => {
    expect(taken().format?.(photo(UNZONED))).toBe("2026-04-24 09:30:00 현지(미확정)");
    expect(taken().format?.(photo({ exif_datetime_original: WRITTEN }))).toBe(
      "2026-04-24 09:30:00 현지(미확정)",
    );
  });

  it("another photo time does not take the zone of the capture time", () => {
    const other = photo({ ...ZONED, exif_datetime_original: "2026:04:25 10:00:00" });
    expect(taken().format?.(other)).toBe("2026-04-25 10:00:00 현지(미확정)");
  });

  it("the CSV has the zone, the exact UTC time and the fraction", () => {
    const [header = "", line = ""] = buildSelectionCsv([photo(ZONED)], [taken()], null)
      .replace("\ufeff", "")
      .split("\r\n");
    const at = (name: string) => line.split(",")[header.split(",").indexOf(name)];
    expect(at("촬영 시각(EXIF)")).toBe("2026-04-24 09:30:00.250 (KST+09:00) · UTC 00:30:00.250");
    expect(at("촬영 시각(EXIF) UTC 원문")).toBe("2026-04-24T00:30:00.25Z");
    expect(at("촬영 시각(EXIF) 시간대 상태")).toBe("UTC 기준 시각");
  });

  it("a time filter finds the photo by the time shown", () => {
    const filter = (value: string) =>
      matchesColumnFilter(taken(), photo(ZONED), { col: taken().id, op: ":", value }, "Asia/Seoul");
    expect(filter("2026-04-24 09:00..2026-04-24 10:00")).toBe(true);
    expect(filter("2026-04-24 00:00..2026-04-24 01:00")).toBe(false);
  });
});
