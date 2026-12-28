import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { installFetch, jsonResponse } from "../features/grid/testSupport";
import { fetchArtifactsPage, resetArtifactCountsCache } from "./collections";
import { fetchCrossKindPage } from "./collections/crossKind";

// Mock of the cross-kind typed listing (artifact_filter.filter_across_kinds): kinds in request
// order, rows matching `artifact_type`; `after=<kind>:<record_index>:<matched>` resumes behind
// the last scanned row; a scan cap ends a window early with `truncated: true` (possibly 0 rows).
const KINDS = ["windows-system", "browser"];
type Rec = { artifact_type: string; path: string; details: object };
const RECORDS: Record<string, Rec[]> = {
  "windows-system": Array.from({ length: 7 }, (_, i) => ({
    artifact_type: i % 2 ? "wer-report" : "web-server-log",
    path: `C:/s/${i}`,
    details: {},
  })),
  browser: Array.from({ length: 5 }, (_, i) => ({
    artifact_type: "web-server-log",
    path: `C:/b/${i}`,
    details: {},
  })),
};

function crossKindServer(calls: string[], records: Record<string, Rec[]> = RECORDS, scanCap = 100_000) {
  return (url: URL) => {
    calls.push(url.search);
    const types = url.searchParams.getAll("artifact_type");
    const path = url.searchParams.get("path_contains");
    const limit = Number(url.searchParams.get("limit") ?? 250);
    const after = url.searchParams.get("after");
    let pos = 0;
    let start = 0;
    let matched = 0;
    let skip = Number(url.searchParams.get("offset") ?? 0);
    if (after) {
      const [kind, index, count] = after.split(":");
      pos = KINDS.indexOf(kind as string);
      start = Number(index) + 1;
      matched = Number(count);
      skip = matched;
    }
    const base = skip;
    const order: Array<[string, number]> = [];
    const byKind: Record<string, unknown[]> = Object.fromEntries(KINDS.map((k) => [k, []]));
    let last: [string, number] | null = null;
    let hasMore = false;
    let exhausted = true;
    let scanned = 0;
    outer: for (let p = pos; p < KINDS.length; p++) {
      const kind = KINDS[p] as string;
      const rows = records[kind] ?? [];
      for (let i = p === pos ? start : 0; i < rows.length; i++) {
        if (scanned >= scanCap) {
          exhausted = false;
          break outer;
        }
        scanned += 1;
        const row = rows[i] as Rec;
        if ((!types.length || types.includes(row.artifact_type)) && (!path || row.path.includes(path))) {
          if (order.length >= limit) {
            hasMore = true;
            exhausted = false;
            break outer;
          }
          if (matched >= skip) {
            byKind[kind]?.push({ ...row, record_index: i });
            order.push([kind, i]);
          }
          matched += 1;
        }
        last = [kind, i];
      }
    }
    let nextAfter = !exhausted && last ? `${last[0]}:${last[1]}:${matched}` : null;
    if (!exhausted && !last && after) nextAfter = after;
    return jsonResponse({
      artifacts: Object.fromEntries(
        KINDS.map((k) => [k, { artifacts: byKind[k], record_count: records[k]?.length }]),
      ),
      cross_kind: {
        kinds: KINDS,
        offset: base,
        limit,
        returned: order.length,
        order,
        record_count: 12,
        matched: exhausted ? matched : null,
        has_more: hasMore || !exhausted,
        next_offset: exhausted ? null : base + order.length,
        next_after: nextAfter,
        scanned,
        truncated: !exhausted && !hasMore,
      },
    });
  };
}

const page = (
  offset: number,
  limit: number,
  types: string[],
  restrict?: (a: readonly string[]) => string[],
) => fetchArtifactsPage("r1", undefined, offset, limit, undefined, undefined, restrict, undefined, types);
const keys = (rows: Array<Record<string, unknown>>) => rows.map((r) => `${r._kind}:${r._index}`);

beforeEach(() => resetArtifactCountsCache());
afterEach(() => vi.unstubAllGlobals());

describe("artifact_type across kinds: cursor paging (after=next_after)", () => {
  it("pages the matches as one collection, continuing with the cursor, never an offset rescan", async () => {
    const calls: string[] = [];
    installFetch({ "/artifacts": crossKindServer(calls) });
    const types = ["web-server-log"];
    const page0 = await page(0, 3, types);
    expect(keys(page0.rows)).toEqual(["windows-system:0", "windows-system:2", "windows-system:4"]);
    expect(page0.offset).toBe(0);
    expect(page0.total).toBeNull();
    expect(page0.hasMore).toBe(true);
    expect(page0.meta).toMatchObject({ matched: null, crossKind: true });

    const page1 = await page(3, 3, types);
    expect(keys(page1.rows)).toEqual(["windows-system:6", "browser:0", "browser:1"]);
    const page2 = await page(6, 3, types);
    expect(keys(page2.rows)).toEqual(["browser:2", "browser:3", "browser:4"]);
    expect(page2.total).toBe(9);
    expect(page2.meta?.matched).toBe(9);
    // Pages 1 and 2 resumed behind the previous page; only page 0 started from the top.
    const later = calls.slice(1).map((q) => new URLSearchParams(q));
    expect(later.every((q) => q.has("after") && !q.has("offset"))).toBe(true);
    expect(later.map((q) => q.get("after"))).toEqual(["windows-system:5:3", "browser:1:6"]);
    expect(later.every((q) => q.getAll("artifact_type").join() === "web-server-log")).toBe(true);
  });

  it("follows truncated (scan-capped) windows: even ones that return 0 rows: until the page is full", async () => {
    // eventlog-logon-session style: the first kind has no match, every window scans 2 rows.
    const records: Record<string, Rec[]> = {
      "windows-system": Array.from({ length: 6 }, (_, i) => ({
        artifact_type: "wer-report",
        path: `C:/s/${i}`,
        details: {},
      })),
      browser: Array.from({ length: 5 }, (_, i) => ({
        artifact_type: i === 1 || i >= 3 ? "eventlog-logon-session" : "other",
        path: `C:/b/${i}`,
        details: {},
      })),
    };
    const calls: string[] = [];
    installFetch({ "/artifacts": crossKindServer(calls, records, 2) });
    const types = ["eventlog-logon-session"];
    const first = await page(0, 2, types);
    expect(keys(first.rows)).toEqual(["browser:1", "browser:3"]);
    expect(first.offset).toBe(0);
    expect(first.hasMore).toBe(true);
    // Windows 1–3 were empty and truncated; each continued with its next_after.
    const afters = calls.slice(1).map((q) => new URLSearchParams(q).get("after"));
    expect(afters[0]).toBe("windows-system:1:0");
    expect(afters[1]).toBe("windows-system:3:0");
    const second = await page(2, 2, types);
    expect(keys(second.rows)).toEqual(["browser:4"]);
    expect(second.offset).toBe(2);
    expect(second.total).toBe(3);
    expect(second.hasMore).toBe(false);
  });

  it("a deep page without a stored cursor starts from the top and keeps only its own positions", async () => {
    const calls: string[] = [];
    installFetch({ "/artifacts": crossKindServer(calls) });
    const deep = await page(6, 3, ["web-server-log"]);
    expect(keys(deep.rows)).toEqual(["browser:2", "browser:3", "browser:4"]);
    expect(deep.offset).toBe(6);
    expect(deep.total).toBe(9);
    expect(new URLSearchParams(calls[0]).has("after")).toBe(false);
  });

  it("a time-sorted listing keeps the server's order across kinds and pages by offset", async () => {
    const queries: URLSearchParams[] = [];
    installFetch({
      "/artifacts": (url) => {
        if (!url.searchParams.has("sort"))
          return jsonResponse({
            artifacts: Object.fromEntries(KINDS.map((k) => [k, { artifacts: [], total: 5 }])),
          });
        queries.push(url.searchParams);
        return jsonResponse({
          artifacts: {
            "windows-system": { artifacts: [{ ...RECORDS["windows-system"]?.[4], record_index: 4 }] },
            browser: {
              artifacts: [3, 1].map((index) => ({ ...RECORDS.browser?.[index], record_index: index })),
            },
          },
          cross_kind: {
            order: [
              ["browser", 3],
              ["windows-system", 4],
              ["browser", 1],
            ],
            matched: 9,
            has_more: true,
            sort: { key: "timestamp", order: "asc", status: "ready", progress: 1 },
          },
        });
      },
    });
    const sorted = await fetchArtifactsPage(
      "run-1",
      undefined,
      3,
      3,
      undefined,
      undefined,
      (available) => available.filter((k) => KINDS.includes(k)),
      { key: "timestamp", order: "asc" },
      ["web-server-log"],
    );
    expect(keys(sorted.rows)).toEqual(["browser:3", "windows-system:4", "browser:1"]);
    expect([sorted.total, sorted.sort?.status]).toEqual([9, "ready"]);
    expect([queries[0]?.get("offset"), queries[0]?.get("sort"), queries[0]?.has("after")]).toEqual([
      "3",
      "timestamp",
      false,
    ]);
  });

  it("rows the result files no longer give leave the count open on every page", async () => {
    const answers = [
      {
        order: [["browser", 0]],
        matched: null,
        unreadable_rows: 3,
        time_undecided_rows: 1,
        next_after: "browser:0:1+3",
        has_more: true,
      },
      {
        order: [["browser", 1]],
        matched: null,
        unreadable_rows: 3,
        time_undecided_rows: 4,
        next_after: null,
        truncated: true,
      },
    ];
    installFetch({
      "/artifacts": (url) => {
        const answer = answers[url.searchParams.has("after") ? 1 : 0] as (typeof answers)[number];
        const rows = answer.order.map(([, index]) => ({ path: `C:/b/${index}`, record_index: index }));
        return jsonResponse({ artifacts: { browser: { artifacts: rows } }, cross_kind: answer });
      },
    });
    for (const offset of [0, 1]) {
      const found = await page(offset, 1, ["web-server-log"]);
      expect(found.rows).toHaveLength(1);
      expect(found).toMatchObject({ total: null, truncated: true, hasMore: offset === 0 });
      expect(found).toMatchObject({ unreadableRows: 3, meta: { matched: null } });
      expect(found.timeUndecidedRows).toBe(offset === 0 ? 1 : 4);
    }
  });

  it("a time-sorted listing with rows it could not read has no total", async () => {
    installFetch({
      "/artifacts": () =>
        jsonResponse({
          artifacts: { browser: { artifacts: [{ record_index: 0 }] }, email: { artifacts: [] } },
          cross_kind: {
            order: [["browser", 0]],
            matched: null,
            unreadable_rows: 2,
            time_undecided_rows: 5,
            has_more: true,
          },
        }),
    });
    const sort = { key: "timestamp", order: "asc" } as const;
    const kinds = ["browser", "email"];
    const none = undefined;
    const found = await fetchCrossKindPage("r1", kinds, 0, 1, none, none, ["x"], 0, none, none, none, sort);
    expect(found).toMatchObject({ total: null, truncated: true, hasMore: true, unreadableRows: 2 });
    expect(found.timeUndecidedRows).toBe(5);
  });

  it("one kind names its unreadable rows too", async () => {
    const pagination = { filtered: true, matched: null, truncated: true, unreadable_rows: 2 };
    installFetch({
      "/artifacts": () =>
        jsonResponse({
          artifacts: { browser: { artifacts: [{ record_index: 0 }], matched: null, pagination } },
        }),
    });
    const found = await fetchCrossKindPage("r1", ["browser"], 0, 5, undefined, undefined, ["x"], 0);
    expect(found).toMatchObject({ total: null, truncated: true, unreadableRows: 2 });
  });

  it("a category view sends its kinds (repeated kind=) and pages the same way", async () => {
    const calls: string[] = [];
    installFetch({
      "/artifacts": (url) =>
        url.searchParams.get("limit") === "1" && !url.searchParams.has("artifact_type")
          ? jsonResponse({
              artifacts: Object.fromEntries(KINDS.map((k) => [k, { artifacts: [], total: 5 }])),
            })
          : crossKindServer(calls)(url),
    });
    const restrict = (available: readonly string[]) => available.filter((k) => KINDS.includes(k));
    const cat = await page(0, 4, ["web-server-log"], restrict);
    expect(cat.kinds?.sort()).toEqual([...KINDS].sort());
    expect(new URLSearchParams(calls[0]).getAll("kind").sort()).toEqual([...KINDS].sort());
    expect(cat.rows).toHaveLength(4);
  });

  it("a path filter alone (all kinds or a category) pages every match, never just the first window", async () => {
    const calls: string[] = [];
    installFetch({
      "/artifacts": (url) =>
        url.searchParams.get("limit") === "1" && !url.searchParams.has("path_contains")
          ? jsonResponse({
              artifacts: Object.fromEntries(KINDS.map((k) => [k, { artifacts: [], total: 5 }])),
            })
          : crossKindServer(calls)(url),
    });
    const restrict = (available: readonly string[]) => available.filter((k) => KINDS.includes(k));
    const byPath = (offset: number, r?: typeof restrict) =>
      fetchArtifactsPage("r1", undefined, offset, 5, undefined, "C:/", r);
    for (const r of [undefined, restrict]) {
      const first = await byPath(0, r);
      expect(keys(first.rows)).toHaveLength(5);
      expect(first).toMatchObject({ total: null, hasMore: true });
      const rest = [await byPath(5, r), await byPath(10, r)];
      expect(keys(rest[0]?.rows ?? [])).toEqual([
        "windows-system:5",
        "windows-system:6",
        "browser:0",
        "browser:1",
        "browser:2",
      ]);
      expect(keys(rest[1]?.rows ?? [])).toEqual(["browser:3", "browser:4"]);
      expect(rest[1]).toMatchObject({ total: 12, hasMore: false });
    }
    expect(calls.every((q) => new URLSearchParams(q).get("path_contains") === "C:/")).toBe(true);
  });
});

it("keeps missing outputs unknown across probes, restrictions and exhausted searches", async () => {
  const missing = {
    records_status: "missing-output",
    record_count: null,
    artifacts: [],
    pagination: { truncated: true },
  };
  const ok = { record_count: 1, artifacts: [{ record_index: 0 }] };
  installFetch({
    "/artifacts": () =>
      jsonResponse({
        artifacts: { browser: ok, email: missing },
        cross_kind: { missing_kinds: ["email"], matched: null, order: [], truncated: true },
      }),
  });
  const get = (path?: string) => fetchArtifactsPage("mixed", undefined, 0, 250, undefined, path);
  expect(await get()).toMatchObject({
    total: null,
    truncated: true,
    missingOutput: true,
    hasMore: false,
    rows: [{ _kind: "browser" }],
  });
  expect(await get("absent")).toMatchObject({ total: null, truncated: true, missingOutput: true, rows: [] });
  expect(
    await fetchArtifactsPage("mixed", undefined, 0, 250, undefined, undefined, () => ["browser"]),
  ).toMatchObject({ total: 1, truncated: false });
});

it.each(["all", "filtered", "sorted", "category"])(
  "keeps readable rows without claiming a total after a lost output (%s)",
  async (mode) => {
    const browser = Array.from({ length: 3 }, (_, record_index) => ({ path: "e", record_index }));
    const lost = {
      artifacts: [],
      records_status: "missing-output",
      record_count: null,
      pagination: { truncated: true },
    };
    installFetch({
      "/artifacts": (url) => {
        const params = url.searchParams;
        const artifacts = { browser: { artifacts: browser, record_count: 3 }, eventlog: lost };
        if (params.has("path_contains") || params.has("sort")) {
          return jsonResponse({
            artifacts,
            cross_kind: {
              order: browser.map((r) => ["browser", r.record_index]),
              matched: null,
              missing_kinds: ["eventlog"],
              truncated: true,
            },
          });
        }
        return jsonResponse({ artifacts });
      },
    });
    const sort = { key: "timestamp", order: "asc" } as const;
    const result =
      mode === "sorted"
        ? await fetchCrossKindPage(
            "r1",
            ["browser", "eventlog"],
            0,
            10,
            undefined,
            "e",
            [],
            0,
            undefined,
            undefined,
            undefined,
            sort,
          )
        : await fetchArtifactsPage(
            "r1",
            undefined,
            0,
            10,
            undefined,
            mode === "filtered" ? "e" : undefined,
            mode === "category" ? () => ["eventlog"] : undefined,
          );
    expect(keys(result.rows)).toEqual(mode === "category" ? [] : ["browser:0", "browser:1", "browser:2"]);
    expect(result).toMatchObject({ total: null, truncated: true, missingOutput: true });
    if (mode === "filtered" || mode === "sorted") expect(result.meta?.matched).toBeNull();
  },
);

it("does not add the recorded count of a kind whose record stream is gone", async () => {
  installFetch({
    "/artifacts": () =>
      jsonResponse({
        artifacts: {
          browser: { artifacts: [{ record_index: 0 }], record_count: 1 },
          email: { artifacts: [], records_status: "missing-record-stream", record_count: 99 },
        },
      }),
  });
  const page = await fetchArtifactsPage("lost-stream", undefined, 0, 10);
  expect(keys(page.rows)).toEqual(["browser:0"]);
  expect(page).toMatchObject({ total: null, truncated: true, missingOutput: true, hasMore: false });
});
