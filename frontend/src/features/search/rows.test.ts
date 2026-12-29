import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CollectionQuery } from "../../contracts/collection";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { useSearchActivity } from "./activity";
import { fetchSearchPage, resetSearchCursors } from "./rows";

const SPEC: NonNullable<CollectionQuery["search"]> = {
  keywords: ["급여대장"],
  combine: "any",
  mode: "exact",
};
const PAGE = 250;

const hit = (n: number) => ({
  doc_id: n,
  collection: "artifacts",
  kind: "eventlog",
  locator: `/artifacts/${n}`,
});

/** Index endpoint serving `total` hits; its cursor is the offset the next page starts at. */
function indexOf(total: number) {
  return (_url: URL, init: RequestInit | undefined) => {
    const body: { page: { limit: number; cursor?: string } } = JSON.parse(String(init?.body));
    const start = body.page.cursor ? Number(body.page.cursor) : 0;
    const rows = Array.from({ length: Math.min(body.page.limit, total - start) }, (_, i) => hit(start + i));
    const end = start + rows.length;
    return jsonResponse({
      rows,
      page: { next_cursor: end < total ? String(end) : null },
      elapsed_ms: 12,
      truncated: false,
      query: { parsed: { warnings: ["2자 이하 검색어는 느립니다"] } },
    });
  };
}

const scanOf = (count: number) => () =>
  jsonResponse({
    backend: "scan",
    truncated: true,
    elapsed_ms: 14_000,
    matches: Array.from({ length: count }, (_, i) => ({ source: "files", pointer: `/candidates/${i}` })),
  });

const noIndex = () => jsonResponse({ detail: "검색 색인이 없습니다. 처리 단계에서 색인을 만드세요" }, 404);

/** Resolves once the activity store reports `backend` as pending (subscribed before the request). */
function pendingBackend(backend: "index" | "scan"): Promise<void> {
  return new Promise((resolve) => {
    const off = useSearchActivity.subscribe((state) => {
      if (state.pending !== backend) return;
      off();
      resolve();
    });
  });
}

beforeEach(() => {
  resetSearchCursors();
  useSearchActivity.setState({ pending: null, arrived: null, scanReason: null, cancelled: false });
});
afterEach(() => vi.unstubAllGlobals());

describe("fetchSearchPage on an index of an earlier version", () => {
  it("uses the bounded scan only for a plain query with a version mismatch code", async () => {
    const response = { detail: "색인을 다시 만드세요", code: "INDEX_VERSION_MISMATCH" };
    const calls = installFetch({
      "/search/query": () => jsonResponse(response, 409),
      "/search": scanOf(2),
    });
    const page = await fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE });
    expect(page.rows).toHaveLength(2);
    expect(useSearchActivity.getState().indexFailure).toBe("stale");
    const search = { ...SPEC, keywords: ["review:relevant"], queries: ["review:relevant"] };
    await expect(fetchSearchPage("r1", { search, offset: 0, limit: PAGE })).rejects.toThrow(response.detail);
    expect(calls).toHaveLength(3);
  });

  it.each(["review:relevant", "near:(급여, 대장, 5)", "급여 AND 대장", "급여대장"])(
    "%s shows the server's reason and never becomes a scan",
    async (query) => {
      const detail = "검색 색인 형식이 오래되었습니다. 처리 단계에서 색인을 다시 만드세요";
      const calls = installFetch({
        "/search/query": () => jsonResponse({ detail, position: 0 }, 409),
        "/search": scanOf(0),
      });
      const search = { ...SPEC, keywords: [query], queries: [query] };
      await expect(fetchSearchPage("r1", { search, offset: 0, limit: PAGE })).rejects.toThrow(detail);
      expect(calls).toHaveLength(1);
      expect(useSearchActivity.getState().pending).toBeNull();
    },
  );
});

describe("fetchSearchPage on the index", () => {
  it("asks for rows only, then pages by the cursor of the page before", async () => {
    const calls = installFetch({ "/search/query": indexOf(300) });
    const first = await fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE });
    expect(calls[0]).toMatchObject({
      url: "/api/runs/r1/search/query",
      method: "POST",
      body: { q: "급여대장", aggregates: false, page: { limit: PAGE } },
    });
    // More rows exist and the total is not known yet: the count is its own request.
    expect(first).toMatchObject({ total: null, hasMore: true, backend: "index", elapsedMs: 12 });
    expect(first.rows).toHaveLength(PAGE);

    const second = await fetchSearchPage("r1", { search: SPEC, offset: PAGE, limit: PAGE });
    expect(calls[1]?.body).toMatchObject({ page: { limit: PAGE, cursor: "250" } });
    expect(second.rows.map((row) => row.doc_id)).toEqual(Array.from({ length: 50 }, (_, i) => 250 + i));
    // The last page fixes the total.
    expect(second).toMatchObject({ total: 300, hasMore: false, offset: PAGE });
  });

  it("walks up to a page whose cursor is gone (rebuilt index)", async () => {
    const calls = installFetch({ "/search/query": indexOf(300) });
    await fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE });
    resetSearchCursors();
    const page = await fetchSearchPage("r1", { search: SPEC, offset: PAGE, limit: PAGE });
    expect(page.rows[0]?.doc_id).toBe(250);
    expect(calls.slice(1).map((call) => call.body)).toMatchObject([
      { page: { limit: PAGE } },
      { page: { limit: PAGE, cursor: "250" } },
    ]);
  });

  it("keeps a refused cursor refused until a new search (no mixed index generations)", async () => {
    let generation = "g1";
    const calls = installFetch({
      "/search/query": (_url, init) => {
        const body: { page: { limit: number; cursor?: string } } = JSON.parse(String(init?.body));
        const [cursorGeneration, offset] = (body.page.cursor ?? `${generation}:0`).split(":");
        if (cursorGeneration !== generation) {
          return jsonResponse({ detail: "커서가 이 질의에 맞지 않습니다" }, 400);
        }
        const start = Number(offset);
        const count = Math.min(body.page.limit, 300 - start);
        const rows = Array.from({ length: count }, (_, i) => hit(start + i));
        const end = start + rows.length;
        return jsonResponse({
          rows,
          page: { next_cursor: end < 300 ? `${generation}:${end}` : null },
          index: { build_id: "b1", generation },
        });
      },
    });
    const first = await fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE });
    expect(first.indexBuild).toBe("b1:g1");
    generation = "g2";
    const changed = "검색 색인이 바뀌었습니다. 처음부터 다시 검색하세요.";
    const secondPage = () => fetchSearchPage("r1", { search: SPEC, offset: PAGE, limit: PAGE });
    await expect(secondPage()).rejects.toThrow(changed);
    await expect(secondPage()).rejects.toThrow(changed);
    expect(calls.slice(1).map((call) => call.body)).toMatchObject([
      { page: { cursor: "g1:250" } },
      { page: { cursor: "g1:250" } },
    ]);
    const again = await fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE });
    const next = await fetchSearchPage("r1", { search: SPEC, offset: PAGE, limit: PAGE });
    expect([again.indexBuild, next.indexBuild]).toEqual(["b1:g2", "b1:g2"]);
    expect(calls.at(-1)?.body).toMatchObject({ page: { cursor: "g2:250" } });
  });

  it("asks once per page after the first page is fetched again on the same index", async () => {
    const answer = indexOf(1000);
    const calls = installFetch({
      "/search/query": async (url, init) => {
        const body = await answer(url, init).json();
        return jsonResponse({ ...body, index: { build_id: "b1", generation: "g1" } });
      },
    });
    const pages = [0, 250, 500, 750];
    for (const offset of pages) await fetchSearchPage("r1", { search: SPEC, offset, limit: PAGE });
    for (const offset of pages) await fetchSearchPage("r1", { search: SPEC, offset, limit: PAGE });
    expect(calls).toHaveLength(2 * pages.length);
  });

  it("reports the first page as pending on the index, then its warnings", async () => {
    installFetch({ "/search/query": indexOf(3) });
    const request = fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE });
    expect(useSearchActivity.getState().pending).toBe("index");
    await request;
    expect(useSearchActivity.getState()).toMatchObject({
      pending: null,
      arrived: { backend: "index", warnings: ["2자 이하 검색어는 느립니다"] },
    });
  });

  it("waits for a query slot while the run's slots are taken, and stops waiting on cancel", async () => {
    vi.useFakeTimers();
    try {
      const answer = indexOf(3);
      let busy = 2;
      const calls = installFetch({
        "/search/query": (url, init) =>
          busy-- > 0 ? jsonResponse({ detail: "검색이 너무 많이 실행 중입니다" }, 429) : answer(url, init),
      });
      const request = fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE });
      await vi.runAllTimersAsync();
      expect((await request).rows).toHaveLength(3);
      expect(calls).toHaveLength(3);

      busy = 1;
      const stop = new AbortController();
      const cancelled = fetchSearchPage("r2", { search: SPEC, offset: 0, limit: PAGE }, stop.signal);
      const settled = expect(cancelled).rejects.toBeDefined();
      await vi.advanceTimersByTimeAsync(0);
      stop.abort();
      await settled;
      await vi.runAllTimersAsync();
      expect(calls).toHaveLength(4);
    } finally {
      vi.useRealTimers();
    }
  });

  it("gives a query error back to the grid and leaves nothing pending", async () => {
    installFetch({
      "/search/query": () => jsonResponse({ detail: "질의 1번째 글자: 닫는 괄호가 없습니다" }, 400),
    });
    await expect(fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE })).rejects.toThrow(
      "질의 1번째 글자: 닫는 괄호가 없습니다",
    );
    expect(useSearchActivity.getState().pending).toBeNull();
  });
});

describe("fetchSearchPage on the scan", () => {
  it("scans once when the run has no index and cuts the grid pages from that response", async () => {
    const calls = installFetch({ "/search/query": noIndex, "/search": scanOf(300) });
    const scanning = pendingBackend("scan");
    const first = await fetchSearchPage("r1", { search: SPEC, offset: 0, limit: PAGE });
    await scanning;
    expect(first).toMatchObject({ total: 300, backend: "scan", truncated: true, offset: 0 });
    expect(first.rows).toHaveLength(PAGE);
    const second = await fetchSearchPage("r1", { search: SPEC, offset: PAGE, limit: PAGE });
    expect(second.rows.map((row) => row.pointer)).toEqual(
      Array.from({ length: 50 }, (_, i) => `/candidates/${250 + i}`),
    );
    expect(calls.filter((call) => call.url.startsWith("/api/runs/r1/search?"))).toHaveLength(1);
    expect(useSearchActivity.getState()).toMatchObject({ arrived: { backend: "scan" }, scanReason: null });
  });

  it("never asks the index for an option only the scan has, and says why", async () => {
    const calls = installFetch({ "/search/query": indexOf(3), "/search": scanOf(2) });
    const page = await fetchSearchPage("r1", {
      search: { ...SPEC, mode: "fuzzy", sources: ["files"] },
      extension: [".txt"],
      offset: 0,
      limit: PAGE,
    });
    expect(page.rows).toHaveLength(2);
    expect(calls).toHaveLength(1);
    const url = new URL(calls[0]?.url ?? "", "http://x");
    expect(url.pathname).toBe("/api/runs/r1/search");
    expect(url.searchParams.getAll("keyword")).toEqual(["급여대장"]);
    expect(url.searchParams.get("search_mode")).toBe("fuzzy");
    expect(url.searchParams.getAll("source")).toEqual(["files"]);
    expect(url.searchParams.getAll("extension")).toEqual([".txt"]);
    expect(useSearchActivity.getState().scanReason).not.toBeNull();
  });
});

it("keeps the server's notes on a scan answer for the status line", async () => {
  const warnings = ["이전 버전이 만든 케이스 DB 색인이라 다음 값은 검색되지 않습니다"];
  installFetch({ "/search": () => jsonResponse({ backend: "fts", matches: [hit(1)], warnings }) });
  await fetchSearchPage("r1", { search: { ...SPEC, mode: "fuzzy" }, offset: 0, limit: PAGE });
  expect(useSearchActivity.getState().arrived).toEqual({ backend: "scan", warnings });
});

it("treats a fallback response at the requested row limit as partial without source counters", async () => {
  installFetch({
    "/search": (url) =>
      jsonResponse({
        matches: Array.from({ length: Number(url.searchParams.get("limit")) }, (_, index) => hit(index)),
        truncated: false,
      }),
  });
  const first = await fetchSearchPage("r1", {
    search: { ...SPEC, mode: "fuzzy" },
    offset: 0,
    limit: PAGE,
  });
  expect(first.rows).toHaveLength(PAGE);
  expect(first.truncated).toBe(true);
});
