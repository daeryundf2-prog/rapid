import { describe, expect, it } from "vitest";
import { DEFAULT_SEARCH_OPTIONS, type SearchOptions } from "../../api/keywordPacks";
import type { CollectionQuery } from "../../contracts/collection";
import {
  combineSearches,
  onlyQuery,
  parseSearchInput,
  type SearchCombine,
  scanLimitation,
  scanNote,
  searchPlan,
  searchSpecOf,
  shownQuery,
  typedQuery,
} from "./queryModel";

type SearchSpec = NonNullable<CollectionQuery["search"]>;

describe("parseSearchInput", () => {
  const cases: ReadonlyArray<readonly [text: string, searches: string[], combine: SearchCombine]> = [
    ["급여대장", ["급여대장"], "any"],
    // WHY: provenance: plain words of a saved search or a link are one search each, any of them; the search box writes the other form.
    ["급여대장 비자금", ["급여대장", "비자금"], "any"],
    ["(급여대장) (비자금)", ["급여대장", "비자금"], "all"],
    ["급여대장,비자금", ["급여대장", "비자금"], "any"],
    ['"급여, 대장" 비자금', ['"급여, 대장"', "비자금"], "any"],
    ["급여대장 비자금, SanDisk", ["급여대장", "비자금", "SanDisk"], "any"],
    ["a a b", ["a", "b"], "any"],
    // A quoted phrase keeps its spaces; a URL or a drive path is a plain word.
    ['"급여 대장" 비자금', ['"급여 대장"', "비자금"], "any"],
    ["https://a.example/x c:\\users\\a", ["https://a.example/x", "c:\\users\\a"], "any"],
    // A text that uses the grammar is one search, read by the server as written.
    ["AnyDesk in:eventlog", ["AnyDesk in:eventlog"], "any"],
    ["eventid:4624 data.LogonType:10", ["eventid:4624 data.LogonType:10"], "any"],
    [
      "in:(eventlog, registry) time:[2025-05-28 .. 2025-05-30]",
      ["in:(eventlog, registry) time:[2025-05-28 .. 2025-05-30]"],
      "any",
    ],
    ["re:/급여 대장/ x", ["re:/급여 대장/ x"], "any"],
    ["eventid:4624 AND data.LogonType:10", ["eventid:4624 AND data.LogonType:10"], "any"],
    ["AnyDesk -svchost", ["AnyDesk -svchost"], "any"],
    ["(a OR b) AND c", ["(a OR b) AND c"], "any"],
    ["(a) OR (b) AND (c)", ["(a) OR (b) AND (c)"], "any"],
    // The form the chips write.
    ["(급여대장) OR (비자금)", ["급여대장", "비자금"], "any"],
    ["(급여대장) AND (비자금) AND (SanDisk)", ["급여대장", "비자금", "SanDisk"], "all"],
    ["(a b)", ["a b"], "any"],
    ["   ", [], "any"],
  ];
  it.each(cases)("%s", (text, searches, combine) => {
    expect(parseSearchInput(text)).toMatchObject({ searches, combine });
  });

  it("lets a scan show any of the words that only stand side by side, and says so", () => {
    const typed = searchSpecOf(parseSearchInput(typedQuery("급여대장 비자금")), DEFAULT_SEARCH_OPTIONS);
    expect(scanLimitation(typed)).toBeNull();
    expect(scanNote(typed)).toContain("하나라도");
    const chosen = searchSpecOf(parseSearchInput("(급여대장) AND (비자금)"), DEFAULT_SEARCH_OPTIONS);
    expect(scanLimitation(chosen)).toContain("모두 일치");
    expect(scanNote(chosen)).toBeNull();
  });
});

describe("typedQuery", () => {
  it.each([
    ["급여대장 비자금", "(급여대장) (비자금)"],
    ["급여대장, 비자금", "급여대장, 비자금"],
    ["급여대장", "급여대장"],
    ['"급여 대장" 비자금', '("급여 대장") (비자금)'],
    ["+82 10-2345-6789", '"+82 10-2345-6789"'],
    ["김영희 010 2345 6789", '(김영희) ("010 2345 6789")'],
    ["50,000,000", '"50,000,000"'],
    ["송금 50,000,000원", '(송금) ("50,000,000원")'],
    ["a AND b", "a AND b"],
    ["AnyDesk -svchost", "AnyDesk -svchost"],
    ["AnyDesk in:eventlog", "AnyDesk in:eventlog"],
    ["(a) OR (b)", "(a) OR (b)"],
    ["1,2", "1,2"],
  ])("%s", (typed, query) => {
    expect(typedQuery(typed)).toBe(query);
    expect(typedQuery(shownQuery(query))).toBe(query);
    expect(shownQuery(query)).not.toMatch(/^\(.*\) \(/);
  });
});

describe("combineSearches", () => {
  const selections: ReadonlyArray<readonly [searches: string[], combine: SearchCombine]> = [
    [["급여대장"], "any"],
    [["급여대장", "비자금"], "any"],
    [["급여대장", "비자금", "SanDisk"], "all"],
    [["a b"], "any"],
    [["eventid:4624 AND data.LogonType:10", "AnyDesk"], "all"],
    [['"급여 대장"', "in:(eventlog, registry)"], "any"],
    [["AnyDesk in:eventlog"], "any"],
    [["(a) AND NOT (b)"], "any"],
  ];
  it.each(selections)("%j (%s) reads back from its query text as the same selection", (searches, combine) => {
    expect(parseSearchInput(combineSearches(searches, combine))).toEqual({ searches, combine });
  });

  it("writes one search as typed and several as a group per search", () => {
    expect(combineSearches(["급여대장"], "all")).toBe("급여대장");
    expect(combineSearches(["급여대장", "비자금"], "any")).toBe("(급여대장) OR (비자금)");
    expect(combineSearches(["급여대장", "비자금"], "all")).toBe("(급여대장) AND (비자금)");
    expect(combineSearches([], "any")).toBe("");
  });
});

describe("onlyQuery", () => {
  it("excludes every other search", () => {
    expect(onlyQuery("a", ["b", "c"])).toBe("(a) AND NOT ((b) OR (c))");
    expect(onlyQuery("a", ["b"])).toBe("(a) AND NOT (b)");
    expect(onlyQuery("a", [])).toBe("a");
  });
});

describe("searchPlan", () => {
  const spec = (over: Partial<SearchSpec> = {}): SearchSpec => ({
    keywords: ["급여대장", "비자금"],
    combine: "any",
    mode: "exact",
    ...over,
  });

  it("runs on the index with the default options", () => {
    expect(searchPlan(spec())).toEqual({ kind: "index", q: "(급여대장) OR (비자금)" });
    expect(searchPlan(spec({ combine: "all" }))).toEqual({ kind: "index", q: "(급여대장) AND (비자금)" });
    expect(searchPlan(spec({ keywords: ["급여대장"], combine: undefined }))).toEqual({
      kind: "index",
      q: "급여대장",
    });
  });

  it("scopes the index query to the chosen sources and extensions", () => {
    expect(
      searchPlan(spec({ keywords: ["급여대장"], sources: ["documents", "files"] }), [".pdf", "hwp"]),
    ).toEqual({
      kind: "index",
      q: "(급여대장) AND in:(docs, files) AND ext:(pdf, hwp)",
    });
  });

  const scanOnly: ReadonlyArray<readonly [name: string, over: Partial<SearchSpec>]> = [
    ["fuzzy matching", { mode: "fuzzy" }],
    ["regex mode", { mode: "regex" }],
    ["hiding known-good files", { hideKnownGood: true }],
    ["the timeline source", { sources: ["files", "timeline"] }],
  ];
  it.each(scanOnly)("leaves %s to the scan", (_name, over) => {
    expect(searchPlan(spec(over)).kind).toBe("scan");
  });
});

describe("searchSpecOf", () => {
  // 옵션 하나를 빠뜨려도 조용하다: 팝오버는 그대로 보여 주고 백엔드는 그대로 받는데
  // 검색만 무시한다. 그래서 옵션 이름 전부를 명세에 닿는지로 고정한다.
  const EVERY_OPTION: SearchOptions = {
    mode: "fuzzy",
    sources: ["documents"],
    extensions: ["pdf"],
    pathContains: "급여",
    fuzzyDistance: 2,
    proximityWindow: 5,
    ocr: false,
    hideKnownGood: true,
    hideHashLists: ["hs-000000000001"],
    keywordPacks: ["금융"],
    limit: 500,
  };

  it("carries every option the popover shows into the spec", () => {
    const spec = searchSpecOf(parseSearchInput("급여대장 비자금"), EVERY_OPTION);
    expect(spec).toEqual({
      keywords: ["급여대장", "비자금"],
      combine: "any",
      mode: "fuzzy",
      fuzzyDistance: 2,
      sources: ["documents"],
      extensions: ["pdf"],
      pathContains: "급여",
      proximityWindow: 5,
      ocr: false,
      keywordPacks: ["금융"],
      hideKnownGood: true,
      hideHashLists: ["hs-000000000001"],
    });
  });

  it("names every option of SearchOptions, so a new one cannot be forgotten here", () => {
    // limit 은 요청 크기라 명세가 아니라 호출부가 정한다.
    const carried = new Set([
      "mode",
      "fuzzyDistance",
      "sources",
      "extensions",
      "pathContains",
      "proximityWindow",
      "ocr",
      "keywordPacks",
      "hideKnownGood",
      "hideHashLists",
    ]);
    const missing = Object.keys(DEFAULT_SEARCH_OPTIONS).filter((key) => key !== "limit" && !carried.has(key));
    expect(missing).toEqual([]);
  });

  it("leaves out what is off, so the request stays the shortest that says the same", () => {
    const spec = searchSpecOf(parseSearchInput("급여대장"), DEFAULT_SEARCH_OPTIONS);
    expect(spec).toEqual({
      keywords: ["급여대장"],
      combine: "any",
      mode: "exact",
      sources: undefined,
      extensions: undefined,
      pathContains: undefined,
      proximityWindow: undefined,
      ocr: true,
      keywordPacks: undefined,
      hideKnownGood: false,
    });
  });
});
