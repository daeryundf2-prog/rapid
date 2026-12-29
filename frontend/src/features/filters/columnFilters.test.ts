import { describe, expect, it } from "vitest";
import type { ColumnFilter, GridRow } from "../../contracts/collection";
import { col, makeRef, makeRow } from "../grid/columns/common";
import type { ColumnSpec } from "../grid/types";
import {
  applyColumnFilters,
  filterKindOf,
  joinTimeRange,
  matchesColumnFilter,
  setColumnFilter,
  splitTimeRange,
  timeBounds,
} from "./columnFilters";
import {
  applyFiltersToQuery,
  clientOnlyFilters,
  EMPTY_FILTERS,
  type FilterState,
  partitionFilters,
  rowExtension,
} from "./filterModel";

const f = (columns: ColumnFilter[], over: Partial<FilterState> = {}): FilterState => ({
  ...EMPTY_FILTERS,
  ...over,
  columns,
});

function row(i: number, size: number, at: string, path: string): GridRow {
  return makeRow(
    makeRef("files", `/candidates/${i}`),
    { title: `file-${i}`, sourcePath: path, timestamp: at },
    { size },
  );
}

const sizeCol: ColumnSpec = col.field("size", "크기", 90, ["analysis"], (r) => r.fields.size as number, {
  align: "right",
});
const columns = new Map<string, ColumnSpec>([
  ["size", sizeCol],
  ["timestamp", col.timestamp()],
  ["path", col.path()],
  ["title", col.title("이름")],
]);
const resolve = (id: string) => columns.get(id);
const rows = [
  row(0, 10, "2025-01-01T10:00:00Z", "C:/a/One.txt"),
  row(1, 2000, "2025-01-15T00:00:00Z", "C:/b/two.txt"),
  row(2, 5000, "2025-02-03T00:00:00Z", "C:/a/three.TXT"),
];

describe("column filter predicates (plan analysis-workbench-p1 U-P1-4)", () => {
  it("folds equivalent extension spellings without changing the source path", () => {
    const path = `C:/자료.${"한글".normalize("NFD")}`;
    const item = row(0, 1, "", path);
    expect(rowExtension(item)).toBe("한글");
    item.fields.extension = ".한글".normalize("NFD");
    expect(rowExtension(item)).toBe("한글");
    expect(item.sourcePath).toBe(path);
  });

  it("infers the input kind: timestamp → time, right-aligned → number, else text", () => {
    expect(filterKindOf(col.timestamp())).toBe("time");
    expect(filterKindOf(sizeCol)).toBe("number");
    expect(filterKindOf(col.path())).toBe("text");
    expect(filterKindOf({ ...col.path(), filterKind: "none" })).toBe("none");
  });

  it("text = case-insensitive contains; number = inclusive min/max; time = [from, to] with whole-day 'to'", () => {
    const keep = (filters: ColumnFilter[]) => applyColumnFilters(rows, filters, resolve).map((r) => r.title);
    expect(keep([{ col: "path", op: ":", value: "/A/" }])).toEqual(["file-0", "file-2"]);
    expect(keep([{ col: "size", op: ">", value: "2000" }])).toEqual(["file-1", "file-2"]);
    expect(
      keep([
        { col: "size", op: ">", value: "100" },
        { col: "size", op: "<", value: "2000" },
      ]),
    ).toEqual(["file-1"]);
    expect(keep([{ col: "timestamp", op: ":", value: "2025-01-01..2025-01-15" }])).toEqual([
      "file-0",
      "file-1",
    ]);
    expect(keep([{ col: "timestamp", op: ":", value: "2025-02-01.." }])).toEqual(["file-2"]);
    // Unknown columns are ignored rather than hiding every row.
    expect(keep([{ col: "nope", op: ":", value: "x" }])).toHaveLength(3);
  });

  it("time bounds are clocks of the display zone the header names; wall clocks and days meet them as written", () => {
    const keep = (rowsIn: GridRow[], value: string) =>
      applyColumnFilters(rowsIn, [{ col: "timestamp", op: ":", value }], resolve, "Asia/Seoul").map(
        (r) => r.title,
      );
    // WHY: 2025-01-01 in Seoul is the UTC timestamp range 2024-12-31T15:00Z to 2025-01-01T14:59:59Z.
    const instants = ["2024-12-31T15:00:00Z", "2025-01-01T14:59:59Z", "2025-01-01T15:00:00Z"].map((at, i) =>
      row(i, 1, at, "C:/a"),
    );
    expect(keep(instants, "2025-01-01..2025-01-01")).toEqual(["file-0", "file-1"]);
    expect(keep(instants, "2025-01-01T15:00:00Z..")).toEqual(["file-2"]);
    const wall = row(3, 1, "2024-01-02T09:00:00", "C:/a");
    wall.fields.details = { timestamp_timezone: "local-unknown" };
    expect(keep([wall], "2024-01-02 08:55..2024-01-02 09:05")).toEqual(["file-3"]);
    expect(keep([wall], "2024-01-02 17:55..2024-01-02 18:05")).toEqual([]);
    expect(keep([wall], "2024-01-02T17:55:00+09:00..2024-01-02T18:05:00+09:00")).toEqual([]);
    const day = row(4, 1, "2024-05-01", "C:/a");
    expect(
      applyColumnFilters(
        [day],
        [{ col: "timestamp", op: ":", value: "2024-05-01..2024-05-01" }],
        resolve,
        "America/New_York",
      ),
    ).toHaveLength(1);
  });

  it.each([
    ["America/New_York", "2025-11-02", "01:59", ["05:59", "06:15", "06:59"]],
    ["Europe/Berlin", "2025-10-26", "02:30", ["00:30", "01:15", "01:30"]],
  ] as const)("matches just the repeated minute in %s", (zone, day, minute, times) => {
    const rows = times.map((at, i) => row(i, 1, `${day}T${at}:10Z`, "/file"));
    const bound = `${day} ${minute}`;
    const filter = { col: "timestamp", op: ":" as const, value: `${bound}..${bound}` };
    expect(applyColumnFilters(rows, [filter], resolve, zone)).toEqual([rows[0], rows[2]]);
    const mixed = { ...filter, value: `${day}T${times[1]}Z..${bound}` };
    expect(applyColumnFilters(rows, [mixed], resolve, zone)).toEqual([rows[1], rows[2]]);
  });

  it("a malformed bound never hides rows (the input marks it invalid instead)", () => {
    expect(matchesColumnFilter(sizeCol, rows[0] as GridRow, { col: "size", op: ">", value: "abc" })).toBe(
      true,
    );
    expect(timeBounds("not-a-date..").valid).toBe(false);
  });

  it("editing helpers replace one operator of one column and split/join time ranges", () => {
    let list = setColumnFilter([], "size", ">", "10");
    list = setColumnFilter(list, "size", "<", "20");
    list = setColumnFilter(list, "size", ">", "15");
    expect(list).toEqual([
      { col: "size", op: "<", value: "20" },
      { col: "size", op: ">", value: "15" },
    ]);
    expect(setColumnFilter(list, "size", "<", " ")).toEqual([{ col: "size", op: ">", value: "15" }]);
    expect(joinTimeRange("2025-01-01", "")).toBe("2025-01-01..");
    expect(joinTimeRange("", "")).toBe("");
    expect(splitTimeRange("..2025-02-01")).toEqual(["", "2025-02-01"]);
  });
});

describe("column filters: server vs client partition (plan §4)", () => {
  it("artifacts: 경로 → path_contains, 유형 → artifact_type; other columns stay client-side", () => {
    const filters = f([
      { col: "path", op: ":", value: "Users" },
      { col: "type", op: ":", value: "web-server-log" },
      { col: "d:source_size", op: ">", value: "1000" },
    ]);
    const plan = partitionFilters({ id: "artifacts", kind: "windows-system" }, filters);
    expect(plan.server).toEqual({ path: "Users", artifactTypes: ["web-server-log"] });
    expect(plan.serverColumns.map((c) => c.col)).toEqual(["path", "type"]);
    expect(plan.clientColumns).toEqual([{ col: "d:source_size", op: ">", value: "1000" }]);
    expect(plan.serverLabels).toEqual(["유형(정확히)", "열 필터"]);
    expect(plan.clientLabels).toEqual(["열 필터"]);
    const query = applyFiltersToQuery(
      { ref: { id: "artifacts", kind: "windows-system" }, offset: 0, limit: 250 },
      filters,
    );
    expect(query.pathContains).toBe("Users");
    expect(query.artifactTypes).toEqual(["web-server-log"]);
    expect(clientOnlyFilters(filters, plan).columns).toEqual(plan.clientColumns);
  });

  it("analysis rows: 경로 → path_contains; search: 확장자 → extension", () => {
    const analysis = partitionFilters(
      { id: "analysis", kind: "carve", analysisId: "a1" },
      f([{ col: "path", op: ":", value: "dump" }]),
    );
    expect(analysis.server.path).toBe("dump");
    expect(analysis.clientColumns).toEqual([]);
    const search = partitionFilters({ id: "search" }, f([{ col: "extension", op: ":", value: ".DOCX" }]));
    expect(search.server.extension).toEqual(["docx"]);
  });

  it("files: every column filter (even 경로) is client-side over loaded rows", () => {
    const plan = partitionFilters(
      { id: "files" },
      f([
        { col: "path", op: ":", value: "Users" },
        { col: "size", op: ">", value: "1000" },
      ]),
    );
    expect(plan.server).toEqual({});
    expect(plan.clientColumns).toHaveLength(2);
    expect(plan.clientLabels).toEqual(["열 필터"]);
  });

  it("the filter-bar path wins path_contains; a 경로 column filter then stays client-side", () => {
    const plan = partitionFilters(
      { id: "artifacts" },
      f([{ col: "path", op: ":", value: "b" }], { path: "a" }),
    );
    expect(plan.server.path).toBe("a");
    expect(plan.clientColumns).toEqual([{ col: "path", op: ":", value: "b" }]);
  });

  it("a 확장자 column filter narrows the filter-bar extensions (AND), never adds to them", () => {
    const column = [{ col: "extension", op: ":" as const, value: "docx" }];
    for (const id of ["files", "search"] as const) {
      const disjoint = partitionFilters({ id }, f(column, { ext: ["pdf"] }));
      expect(disjoint.server.extension).toEqual(["pdf"]);
      expect(disjoint.clientColumns).toEqual(column);
      expect(clientOnlyFilters(f(column, { ext: ["pdf"] }), disjoint).columns).toEqual(column);
      const overlap = partitionFilters({ id }, f(column, { ext: ["pdf", "docx"] }));
      expect(overlap.server.extension).toEqual(["docx"]);
      expect(overlap.clientColumns).toEqual([]);
    }
  });
});

describe("메모 있음 filter (검토 panel)", () => {
  it("keeps only rows with a note, client-side, and round-trips note=1", async () => {
    const { rowMatchesFilters, filtersFromRoute, filtersToRoutePatch } = await import("./filterModel");
    const { parseHash, serializeRoute } = await import("../../router");
    const withNote = makeRow(
      makeRef("review", "case-db:file_record:1"),
      { title: "a" },
      { note: "확인 필요" },
    );
    const without = makeRow(makeRef("review", "case-db:file_record:2"), { title: "b" }, {});
    const filters = { ...EMPTY_FILTERS, notes: true };
    expect(rowMatchesFilters(withNote, filters)).toBe(true);
    expect(rowMatchesFilters(without, filters)).toBe(false);
    expect(partitionFilters({ id: "review" }, filters).clientLabels).toEqual(["메모 있음"]);
    const route = parseHash("#/case/r/review/board?note=1");
    expect(filtersFromRoute(route).notes).toBe(true);
    expect(serializeRoute({ ...route, ...filtersToRoutePatch({ ...EMPTY_FILTERS }) })).toBe(
      "#/case/r/review/board",
    );
  });
});
