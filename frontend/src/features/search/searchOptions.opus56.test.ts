import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_SEARCH_OPTIONS, type SearchOptions } from "../../api/keywordPacks";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { parseSearchInput, searchPlan, searchSpecOf } from "./queryModel";
import { fetchSearchPage, resetSearchCursors } from "./rows";

const PAGE = 250;
const specFor = (q: string, options: Partial<SearchOptions> = {}) =>
  searchSpecOf(parseSearchInput(q), { ...DEFAULT_SEARCH_OPTIONS, ...options });
const page = (q: string, options: Partial<SearchOptions> = {}, offset = 0, extension?: string[]) =>
  fetchSearchPage("r1", { search: specFor(q, options), extension, offset, limit: PAGE });
const paramsOf = (url: string | undefined) => new URL(url ?? "", "http://x").searchParams;

const noIndex = () => jsonResponse({ detail: "검색 색인이 없습니다. 처리 단계에서 색인을 만드세요" }, 404);
const scanOf = (count: number) => () =>
  jsonResponse({
    matches: Array.from({ length: count }, (_, i) => ({ source: "files", pointer: `/candidates/${i}` })),
  });
const indexOf = (total: number) => (_url: URL, init: RequestInit | undefined) => {
  const body: { page: { limit: number; cursor?: string } } = JSON.parse(String(init?.body));
  const start = Number(body.page.cursor ?? 0);
  const rows = Array.from({ length: Math.min(body.page.limit, total - start) }, (_, i) => ({
    doc_id: start + i,
  }));
  const end = start + rows.length;
  return jsonResponse({ rows, page: { next_cursor: end < total ? String(end) : null } });
};

beforeEach(() => resetSearchCursors());
afterEach(() => vi.unstubAllGlobals());

describe("search options reach the request (B1)", () => {
  it("the scan request carries every option", async () => {
    const calls = installFetch({ "/search": scanOf(0) });
    await page("급여대장", {
      mode: "fuzzy",
      fuzzyDistance: 2,
      sources: ["documents"],
      hideKnownGood: true,
      extensions: ["pdf"],
      pathContains: "Users/a",
      proximityWindow: 5,
      ocr: false,
      keywordPacks: ["pii", "exfiltration"],
    });
    const params = paramsOf(calls[0]?.url);
    expect(params.getAll("keyword")).toEqual(["급여대장"]);
    expect(params.get("search_mode")).toBe("fuzzy");
    expect(params.get("fuzzy_distance")).toBe("2");
    expect(params.getAll("source")).toEqual(["documents"]);
    expect(params.get("hide_known_good")).toBe("true");
    expect(params.getAll("extension")).toEqual(["pdf"]);
    expect(params.get("path_contains")).toBe("Users/a");
    expect(params.get("proximity_window")).toBe("5");
    expect(params.get("ocr")).toBe("false");
    expect(params.getAll("keyword_pack")).toEqual(["pii", "exfiltration"]);
  });

  it.each([
    ["path", { pathContains: "Users" }],
    ["proximity", { proximityWindow: 3 }],
    ["OCR off", { ocr: false }],
    ["keyword pack", { keywordPacks: ["pii"] }],
  ] as const)("an option the index lacks (%s) goes to the scan with a reason", (_name, options) => {
    const plan = searchPlan(specFor("급여대장", { ...options } as Partial<SearchOptions>));
    expect(plan.kind).toBe("scan");
  });

  it("the extension option narrows an index search, together with the grid's extension filter", () => {
    expect(searchPlan(specFor("급여대장", { extensions: [".PDF"] }))).toEqual({
      kind: "index",
      q: "(급여대장) AND ext:(PDF)",
    });
    expect(searchPlan(specFor("급여대장", { extensions: ["pdf", "hwp"] }), ["hwp"])).toEqual({
      kind: "index",
      q: "(급여대장) AND ext:(hwp) AND ext:(pdf, hwp)",
    });
  });

  it("two extension filters without a common extension match nothing, without a request", async () => {
    const calls = installFetch({ "/search": scanOf(3) });
    const result = await page("급여대장", { mode: "fuzzy", extensions: ["pdf"] }, 0, ["hwp"]);
    expect(result.rows).toEqual([]);
    expect(calls).toHaveLength(0);
  });
});

describe("quoted phrases on the index (B2)", () => {
  it.each([
    ['"wire transfer"', '"wire transfer"'],
    ['"wire transfer" 비자금', '("wire transfer") OR (비자금)'],
    ['"eventid:4624"', '"eventid:4624"'],
    ["(a b)", "(a b)"],
    ["AnyDesk in:eventlog", "AnyDesk in:eventlog"],
  ])("%s is asked as %s", (text, q) => {
    expect(searchPlan(specFor(text))).toEqual({ kind: "index", q });
  });

  it("the scan still gets the phrase as one keyword without its quotes", async () => {
    const calls = installFetch({ "/search/query": noIndex, "/search": scanOf(1) });
    await page('"wire transfer"');
    expect(paramsOf(calls[1]?.url).getAll("keyword")).toEqual(["wire transfer"]);
  });
});

describe("searches the scan cannot express (B3)", () => {
  it.each([
    ["(급여대장) AND (비자금)", {}],
    ["eventid:4624 AND AnyDesk", {}],
    ["(급여대장) AND (비자금)", { mode: "fuzzy" }],
    ["급여대장 -비자금", { pathContains: "Users" }],
  ] as const)("%s %j fails with a reason instead of listing any-match rows", async (text, options) => {
    const calls = installFetch({ "/search/query": noIndex, "/search": scanOf(3) });
    await expect(page(text, { ...options })).rejects.toThrow("원본 스캔에서는");
    expect(calls.some((call) => call.url.startsWith("/api/runs/r1/search?"))).toBe(false);
  });
});

describe("hidden hash lists", () => {
  const hideHashLists = ["hs-000000000001"];

  it("reach every page of the index search", async () => {
    const calls = installFetch({ "/search/query": indexOf(600) });
    await page("급여대장", { hideHashLists });
    await page("급여대장", { hideHashLists }, PAGE);
    expect(calls.map((call) => (call.body as { options?: unknown }).options)).toEqual([
      { hide_hashsets: hideHashLists },
      { hide_hashsets: hideHashLists },
    ]);
  });

  it("a search without them starts from its own first row", async () => {
    const calls = installFetch({ "/search/query": indexOf(600) });
    await page("급여대장", { hideHashLists });
    await page("급여대장", {}, PAGE);
    expect(calls.slice(1).map((call) => (call.body as { page: { cursor?: string } }).page.cursor)).toEqual([
      undefined,
      String(PAGE),
    ]);
  });

  it("fail with a reason on a run without an index instead of showing the files", async () => {
    const calls = installFetch({ "/search/query": noIndex, "/search": scanOf(3) });
    await expect(page("급여대장", { hideHashLists })).rejects.toThrow("해시 목록으로 숨기기를");
    expect(calls.some((call) => call.url.startsWith("/api/runs/r1/search?"))).toBe(false);
  });
});

describe("one search keeps one backend (B4)", () => {
  it("an index built after the first scan page does not answer the later pages", async () => {
    let ready = false;
    installFetch({
      "/search/query": (url, init) => (ready ? indexOf(600)(url, init) : noIndex()),
      "/search": scanOf(300),
    });
    expect((await page("급여대장")).rows).toHaveLength(PAGE);
    ready = true;
    const second = await page("급여대장", {}, PAGE);
    expect(second.backend).toBe("scan");
    expect(second.rows[0]).toMatchObject({ pointer: "/candidates/250" });
  });

  it("an index removed after the first page does not continue with scan rows", async () => {
    let ready = true;
    installFetch({
      "/search/query": (url, init) => (ready ? indexOf(600)(url, init) : noIndex()),
      "/search": scanOf(600),
    });
    await page("급여대장");
    ready = false;
    await expect(page("급여대장", {}, PAGE)).rejects.toThrow("검색 색인이 바뀌었습니다");
  });

  it("a refetch of every page together follows the first page's backend", async () => {
    let ready = false;
    installFetch({
      "/search/query": (url, init) => (ready ? indexOf(600)(url, init) : noIndex()),
      "/search": scanOf(600),
    });
    await page("급여대장");
    await page("급여대장", {}, PAGE);
    ready = true;
    const both = await Promise.all([page("급여대장"), page("급여대장", {}, PAGE)]);
    expect(both.map((result) => result.backend)).toEqual(["index", "index"]);
  });
});

describe("only a missing or unreadable index falls back to the scan (B5)", () => {
  it.each([
    ["해시 세트를 찾을 수 없습니다: s1", 404],
    ["완료된 처리 작업이 아닙니다", 409],
  ])("%s (%i) is shown", async (detail, status) => {
    const calls = installFetch({
      "/search/query": () => jsonResponse({ detail }, status),
      "/search": scanOf(0),
    });
    await expect(page("급여대장")).rejects.toThrow(detail);
    expect(calls).toHaveLength(1);
  });

  it("an unreadable index still falls back", async () => {
    installFetch({
      "/search/query": () =>
        jsonResponse(
          {
            detail:
              "검색 색인을 읽을 수 없습니다(file is not a database). 처리 단계에서 색인을 다시 만드세요",
          },
          409,
        ),
      "/search": scanOf(2),
    });
    expect((await page("급여대장")).rows).toHaveLength(2);
  });
});

describe("dates of a search are read in the display zone", () => {
  it("sends the zone with a time condition only", async () => {
    const calls = installFetch({ "/search/query": indexOf(1) });
    const search = (q: string) => ({ ...specFor(q), tz: "Asia/Seoul" }) as ReturnType<typeof specFor>;
    await fetchSearchPage("r1", { search: search("time:2026-12-29"), offset: 0, limit: PAGE });
    await fetchSearchPage("r1", { search: search('급여 "time:"'), offset: 0, limit: PAGE });
    expect(calls[0]?.body).toMatchObject({ options: { tz: "Asia/Seoul" } });
    expect(calls[1]?.body).not.toHaveProperty("options");
  });
});
