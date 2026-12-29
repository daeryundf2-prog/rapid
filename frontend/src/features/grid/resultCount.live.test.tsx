import { act, cleanup, fireEvent, screen, within } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { announce, LiveRegion } from "../../a11y";
import {
  ANNOUNCE_DEBOUNCE_MS,
  ANNOUNCE_HOLD_MS,
  getAnnouncerSnapshot,
  resetAnnouncer,
  subscribeAnnouncer,
} from "../../a11y/announcer";
import { useAppStore } from "../../state/store";
import { useFilterStore } from "../filters/filterStore";
import { openStage } from "../stages/stages";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import { TRUNCATED_NOTICE, timeUndecidedNotice, unreadableRowsNotice } from "./GridToolbar";
import {
  deferred,
  fileCandidates,
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
  sortedArtifactsHandler,
} from "./testSupport";

let restoreLayout: () => void;
const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

const view = () => (
  <>
    <LiveRegion />
    <DataGrid />
  </>
);

beforeEach(() => {
  vi.useFakeTimers();
  resetAnnouncer();
  resetGridStore();
  restoreLayout = mockLayout();
});

afterEach(() => {
  cleanup();
  restoreLayout();
  resetAnnouncer();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it("keeps the Process stage announcement after leaving Files with a count pending", async () => {
  installFetch({ "/files": filesHandler(12) });
  const previousRoute = useAppStore.getState().route;
  useAppStore.setState({ route: { runId: "run-1", collection: "files" } });
  const grid = renderWithClient(<DataGrid />);
  renderWithClient(<LiveRegion />);
  try {
    await advance(10);
    expect(screen.getByRole("grid").getAttribute("aria-rowcount")).toBe("13");
    const polite = screen.getByTestId("live-polite");
    expect(polite.textContent).toBe("");
    act(() => openStage("process"));
    grid.unmount();
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(polite.textContent?.trim()).toBe("단계: 처리");
    await advance(ANNOUNCE_HOLD_MS + 1);
    expect(polite.textContent?.trim()).toBe("단계: 처리");
  } finally {
    useAppStore.setState({ route: previousRoute });
  }
});

it("withdraws the displayed count while another folder loads and announces its result", async () => {
  const { promise: folderReady, resolve: release } = deferred();
  installFetch({
    "/files": async (url, init) => {
      if (!url.searchParams.has("path_prefix")) return filesHandler(12)(url, init);
      await folderReady;
      return filesHandler(3)(url, init);
    },
  });
  const view = (dir?: string) => (
    <StrictMode>
      <LiveRegion />
      <DataGrid collection={{ id: "files", dir }} />
    </StrictMode>
  );
  const { rerender } = renderWithClient(view());
  const polite = screen.getByTestId("live-polite");
  try {
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(polite.textContent?.trim()).toBe("12건");
    rerender(view("folder"));
    expect(polite.textContent).toBe("");
    await act(async () => release());
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(polite.textContent?.trim()).toBe("3건");
  } finally {
    release();
  }
});

it.each([
  { name: "stopped at the scan cap", total: null, truncated: true, shown: "1건 이상" },
  { name: "scanned to the end", total: 1, truncated: false, shown: "1건" },
])("the toolbar count of a filtered kind: $name", async ({ total, truncated, shown }) => {
  installFetch({
    "/artifacts": () =>
      jsonResponse({
        artifacts: {
          eventlog: {
            artifacts: [{ artifact_type: "e", path: "C:/x/Security.evtx", details: {}, record_index: 4 }],
            record_count: 3_000_000,
            matched: total,
            pagination: { filtered: true, truncated, total, matched: total, has_more: false },
          },
        },
      }),
  });
  renderWithClient(<DataGrid collection={{ id: "artifacts", kind: "eventlog" }} />);
  await advance(10);
  expect(screen.getByTestId("filter-result-count").textContent).toBe(shown);
  expect(screen.queryByText(TRUNCATED_NOTICE) !== null).toBe(truncated);
});

it("rows that could not be read are named as such, not as a cap", async () => {
  const pagination = { filtered: true, truncated: true, total: null, matched: null, unreadable_rows: 301 };
  installFetch({
    "/artifacts": () =>
      jsonResponse({
        artifacts: {
          eventlog: {
            artifacts: [{ artifact_type: "e", path: "C:/x/Security.evtx", details: {}, record_index: 4 }],
            record_count: 601,
            matched: null,
            pagination,
          },
        },
      }),
  });
  renderWithClient(<DataGrid collection={{ id: "artifacts", kind: "eventlog" }} />);
  await advance(10);
  expect(screen.getByText(unreadableRowsNotice(301)).textContent).toContain("301행 이상을 읽지 못해");
  expect(screen.getByTestId("filter-result-count").textContent).toBe("1건 이상");
  expect(screen.queryByText(TRUNCATED_NOTICE)).toBeNull();
});

it.each([
  { name: "a scan that reached the end", matched: 1, has_more: false, atLeast: false },
  { name: "more rows to scan", matched: null, has_more: true, atLeast: true },
])(
  "rows whose time names no zone are named beside the count: $name",
  async ({ matched, has_more, atLeast }) => {
    const pagination = { filtered: true, total: matched, matched, has_more, time_undecided_rows: 1204 };
    installFetch({
      "/artifacts": () =>
        jsonResponse({
          artifacts: {
            eventlog: {
              artifacts: [{ artifact_type: "e", path: "C:/x/a.evtx", details: {}, record_index: 4 }],
              matched,
              pagination,
            },
          },
        }),
    });
    renderWithClient(<DataGrid collection={{ id: "artifacts", kind: "eventlog" }} />);
    await advance(10);
    expect(screen.getByText(timeUndecidedNotice(1204, atLeast)).textContent).toContain(
      atLeast ? "1,204행 이상을" : "1,204행을",
    );
    expect(screen.queryByText(TRUNCATED_NOTICE)).toBeNull();
  },
);

it("a files list names them too, and a list without one says nothing", async () => {
  let undecided: number | undefined = 7;
  installFetch({
    "/files": () =>
      jsonResponse({
        candidates: [{ path: "C:/a.txt", name: "a.txt" }],
        matched: 1,
        pagination: { total: 1, matched: 1, filtered: true, time_undecided_rows: undecided },
      }),
  });
  const shown = renderWithClient(<DataGrid collection={{ id: "files" }} />);
  await advance(10);
  expect(screen.getByText(timeUndecidedNotice(7))).toBeTruthy();
  shown.unmount();
  undecided = undefined;
  renderWithClient(<DataGrid collection={{ id: "files" }} />);
  await advance(10);
  expect(screen.queryByText(/정할 수 없는/)).toBeNull();
});

const filesView = (dir?: string) => (
  <>
    <LiveRegion />
    <DataGrid collection={{ id: "files", dir }} />
  </>
);

it("withdraws the old count and stays silent when a folder request fails", async () => {
  installFetch({
    "/files": (url, init) =>
      url.searchParams.has("path_prefix")
        ? jsonResponse({ detail: "synthetic folder unavailable" }, 403)
        : filesHandler(12)(url, init),
  });
  const { rerender } = renderWithClient(filesView());
  const polite = screen.getByTestId("live-polite");
  await advance(10);
  await advance(ANNOUNCE_DEBOUNCE_MS.polite);
  expect(polite.textContent).toMatch(/^12건/);
  rerender(filesView("folder"));
  await advance(10);
  await advance(ANNOUNCE_DEBOUNCE_MS.polite);
  expect(screen.getByTestId("error-state").textContent).toMatch(/목록을 불러오지 못했습니다.*synthetic/);
  expect(polite.textContent).toBe("");
});

it("announces the cached UTC list when returning from Seoul with off-hours active", async () => {
  const previousRoute = useAppStore.getState().route;
  const setZone = (tz: string) =>
    useAppStore.setState({ route: { runId: "run-1", collection: "files", offhours: true, tz } });
  setZone("utc");
  const calls = installFetch({
    "/files": (url, init) => filesHandler(url.searchParams.get("tz") === "UTC" ? 12 : 3)(url, init),
  });
  const grid = renderWithClient(filesView());
  const polite = screen.getByTestId("live-polite");
  try {
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(polite.textContent).toMatch(/^12건/);
    act(() => setZone("Asia/Seoul"));
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(polite.textContent).toMatch(/^3건/);
    act(() => setZone("utc"));
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(calls.filter((call) => call.url.includes("/files?"))).toHaveLength(2);
    expect(screen.getByRole("grid").getAttribute("aria-rowcount")).toBe("13");
    expect(polite.textContent).toMatch(/^12건/);
  } finally {
    grid.unmount();
    useAppStore.setState({ route: previousRoute });
  }
});

function recordPoliteMessages() {
  const messages: string[] = [];
  const stop = subscribeAnnouncer(() => {
    const message = getAnnouncerSnapshot().polite.trim();
    if (message) messages.push(message);
  });
  return { messages, stop };
}

it("shows the first index page immediately and announces the confirmed total once", async () => {
  const { promise: countReady, resolve: release } = deferred();
  useGridLocalStore
    .getState()
    .setRoute({ collection: { id: "search" }, search: { keywords: ["sample"], mode: "exact" } });
  installFetch({
    "/search/index": () => jsonResponse({ status: "ready", doc_count: 1200 }),
    "/search/count": async () => {
      await countReady;
      return jsonResponse({ items: [{ count: 900, count_exact: true }] });
    },
    "/search/query": async (_, init) => {
      const { cursor, limit } = JSON.parse(String(init?.body)).page;
      if (cursor) await countReady;
      const start = Number(cursor ?? 0);
      const end = Math.min(900, start + limit);
      return jsonResponse({
        rows: Array.from({ length: end - start }, (_, i) => ({
          doc_id: start + i,
          collection: "files",
          locator: `/candidates/${start + i}`,
        })),
        page: { next_cursor: end < 900 ? String(end) : null },
        elapsed_ms: 7,
      });
    },
  });
  const { messages, stop } = recordPoliteMessages();
  try {
    renderWithClient(view());
    const count = screen.getByTestId("filter-result-count");
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(count.textContent).toBe("250건");
    await act(async () => release());
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(count.textContent).toBe("900건");
    expect(screen.getByTestId("live-polite").textContent?.trim()).toBe("900건");
    expect(messages).toEqual(["900건"]);
  } finally {
    release();
    stop();
  }
});

it("publishes a single result when the runs poll supplies metadata for the same list", async () => {
  const { runs, runsStatus } = useAppStore.getState();
  useGridLocalStore.getState().setRoute({ collection: { id: "artifacts", kind: "windows-prefetch" } });
  const calls = installFetch({
    "/artifacts": sortedArtifactsHandler({ total: 12 }),
    "/tree": () => jsonResponse({ nodes: [] }),
  });
  const { messages, stop } = recordPoliteMessages();
  const grid = renderWithClient(view());
  try {
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    const initial = screen.getByTestId("live-polite").textContent?.trim();
    expect(initial).toMatch(/^12건/);
    act(() =>
      useAppStore
        .getState()
        .setRuns([
          { run_id: "run-1", origin: "imported", updated_at: "2026-01-01T00:00:00Z", status: "completed" },
        ]),
    );
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(calls.filter((call) => call.url.includes("/artifacts?"))).toHaveLength(2);
    expect(screen.getByTestId("filter-result-count").textContent).toBe("12건");
    expect(messages).toEqual([initial]);
  } finally {
    stop();
    grid.unmount();
    useAppStore.setState({ runs, runsStatus });
  }
});

async function settleAnnouncement() {
  await advance(10);
  await advance(ANNOUNCE_DEBOUNCE_MS.polite);
}

it("waits for an exact count after the index query runs out of time", async () => {
  const { promise: countReady, resolve: release } = deferred();
  useGridLocalStore.getState().setRoute({
    collection: { id: "search" },
    search: { keywords: ["re:/[Q]{3}[Z]{3}/"], mode: "exact" },
  });
  installFetch({
    "/search/index": () => jsonResponse({ status: "ready", doc_count: 1200 }),
    "/search/query": () =>
      jsonResponse({
        rows: [],
        truncated: true,
        elapsed_ms: 7,
        page: { total: 0, total_exact: false, next_cursor: null },
      }),
    "/search/count": async () => {
      await countReady;
      return jsonResponse({ items: [{ count: 900, count_exact: true }] });
    },
  });
  const { messages, stop } = recordPoliteMessages();
  try {
    renderWithClient(view());
    await settleAnnouncement();
    expect(messages).toEqual([]);
    await act(async () => release());
    await settleAnnouncement();
    expect(messages).toEqual(["900건"]);
  } finally {
    release();
    stop();
  }
});

it("announces the cached folder's total after sorting a different folder", async () => {
  const calls = installFetch({
    "/files": (url) => {
      const total = url.searchParams.get("path_prefix") === "small" ? 3 : 900;
      const offset = Number(url.searchParams.get("offset"));
      const end = Math.min(total, offset + Number(url.searchParams.get("limit")));
      return jsonResponse({
        candidates: fileCandidates(offset, end),
        matched: total,
        pagination: { truncated: false, has_more: end < total },
      });
    },
  });
  const { messages, stop } = recordPoliteMessages();
  try {
    const grid = renderWithClient(filesView("big"));
    await settleAnnouncement();
    grid.rerender(filesView("small"));
    await settleAnnouncement();
    const size = screen.getByRole("columnheader", { name: /크기/ });
    fireEvent.click(within(size).getByRole("button"));
    expect(size.getAttribute("aria-sort")).toBe("ascending");

    const requests = calls.filter((call) => call.url.includes("/files?")).length;
    grid.rerender(filesView("big"));
    await settleAnnouncement();
    expect(calls.filter((call) => call.url.includes("/files?"))).toHaveLength(requests);
    expect(screen.getByTestId("filter-result-count").textContent).toBe("900건");
    expect(screen.getByRole("grid").getAttribute("aria-rowcount")).toBe("901");
    expect(messages).toEqual([
      expect.stringMatching(/^900건/),
      expect.stringMatching(/^3건/),
      expect.stringMatching(/^900건/),
    ]);
  } finally {
    stop();
  }
});

it("announces the server's exact total for a list text filter", async () => {
  useGridLocalStore.getState().setRoute({ q: "not-in-any-page" });
  installFetch({ "/files": filesHandler(900) });
  const { messages, stop } = recordPoliteMessages();
  try {
    renderWithClient(filesView());
    await settleAnnouncement();
    expect(screen.getByTestId("filter-result-count").textContent).toBe("0건");
    expect(messages).toEqual([expect.stringMatching(/^0건/)]);
  } finally {
    stop();
  }
});

const artifacts = { id: "artifacts", kind: "windows-prefetch" } as const;

function refreshImportedRun() {
  act(() =>
    useAppStore
      .getState()
      .setRuns([
        { run_id: "run-1", origin: "imported", updated_at: "2026-01-01T00:00:00Z", status: "completed" },
      ]),
  );
}

it("replaces a queued count when refreshed metadata changes the result before publication", async () => {
  const { runs, runsStatus } = useAppStore.getState();
  useGridLocalStore.getState().setRoute({ collection: artifacts });
  let total = 12;
  const calls = installFetch({
    "/artifacts": (url, init) => sortedArtifactsHandler({ total })(url, init),
    "/tree": () => jsonResponse({ nodes: [] }),
  });
  const { messages, stop } = recordPoliteMessages();
  const grid = renderWithClient(view());
  try {
    await advance(10);
    expect(screen.getByTestId("filter-result-count").textContent).toBe("12건");
    expect(screen.getByTestId("live-polite").textContent).toBe("");
    total = 3;
    refreshImportedRun();
    await settleAnnouncement();
    expect(calls.filter((call) => call.url.includes("/artifacts?"))).toHaveLength(2);
    expect(screen.getByTestId("filter-result-count").textContent).toBe("3건");
    expect(messages).toEqual(["3건"]);
  } finally {
    stop();
    grid.unmount();
    useAppStore.setState({ runs, runsStatus });
  }
});

const serverSort = { key: "details.run_count", order: "asc" } as const;

it("withdraws a sorted listing's pending announcement on stage exit", async () => {
  const { route } = useAppStore.getState();
  useGridLocalStore.getState().setRoute({ collection: artifacts, sort: serverSort });
  useAppStore.setState({ route: { runId: "run-1", collection: "artifacts", kind: artifacts.kind } });
  installFetch({ "/artifacts": sortedArtifactsHandler({ total: 12 }) });
  const grid = renderWithClient(<DataGrid />);
  renderWithClient(<LiveRegion />);
  try {
    await advance(10);
    expect(screen.getByTestId("grid-sort-status").textContent).toContain("전체 12건");
    act(() => openStage("process"));
    grid.unmount();
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    const polite = screen.getByTestId("live-polite");
    expect(polite.textContent?.trim()).toBe("단계: 처리");
    await advance(ANNOUNCE_HOLD_MS + 1);
    expect(polite.textContent?.trim()).toBe("단계: 처리");
  } finally {
    useAppStore.setState({ route });
  }
});

it("announces a server sort once across a metadata refresh of the same listing", async () => {
  const { runs, runsStatus } = useAppStore.getState();
  useGridLocalStore.getState().setRoute({ collection: artifacts, sort: serverSort });
  const calls = installFetch({
    "/artifacts": sortedArtifactsHandler({ total: 12 }),
    "/tree": () => jsonResponse({ nodes: [] }),
  });
  const { messages, stop } = recordPoliteMessages();
  const grid = renderWithClient(view());
  try {
    await settleAnnouncement();
    refreshImportedRun();
    await settleAnnouncement();
    expect(calls.filter((call) => call.url.includes("/artifacts?"))).toHaveLength(2);
    expect(messages).toEqual(["정렬: 실행 횟수 오름차순 (전체 12건)"]);
  } finally {
    stop();
    grid.unmount();
    useAppStore.setState({ runs, runsStatus });
  }
});

it("keeps a limit-stopped fallback scan silent even when its time budget was sufficient", async () => {
  useGridLocalStore.getState().setRoute({
    collection: { id: "search" },
    search: { keywords: ["sample"], mode: "fuzzy" },
  });
  installFetch({
    "/search": () =>
      jsonResponse({
        backend: "scan",
        truncated: false,
        scanned: { files: { complete: false, stopped: "limit" } },
        matches: [{ source: "files", pointer: "/candidates/0" }],
      }),
  });
  const { messages, stop } = recordPoliteMessages();
  try {
    renderWithClient(view());
    await settleAnnouncement();
    expect(screen.getByTestId("filter-result-count").textContent).toBe("1건");
    expect(screen.getByRole("grid").getAttribute("aria-rowcount")).toBe("-1");
    expect(messages).toEqual([]);
  } finally {
    stop();
  }
});

const spoken = () => screen.getByTestId("live-polite").textContent?.trim();
const shown = () => screen.getByTestId("filter-result-count").textContent;

it("withdraws a queued count during an in-place refresh", async () => {
  const { promise: delay, resolve: finish } = deferred();
  let refreshing = false;
  const calls = installFetch({
    "/files": async (url, init) => {
      if (refreshing) await delay;
      return filesHandler(refreshing ? 3 : 12)(url, init);
    },
  });
  const { client } = renderWithClient(view());
  await advance(10);
  expect([shown(), spoken()]).toEqual(["12건", ""]);
  refreshing = true;
  act(() => {
    void client.invalidateQueries({ queryKey: ["collection", "run-1", "files"] });
  });
  await settleAnnouncement();
  const whileLoading = spoken();
  await act(async () => finish());
  await settleAnnouncement();
  expect(calls.filter((c) => c.url.includes("/files?"))).toHaveLength(2);
  expect([whileLoading, shown(), spoken()]).toEqual(["", "3건", expect.stringMatching(/^3건/)]);
});
const aria = () => screen.getByRole("grid").getAttribute("aria-rowcount");
const route = (patch: Parameters<ReturnType<typeof useGridLocalStore.getState>["setRoute"]>[0]) =>
  act(() => useGridLocalStore.getState().setRoute(patch));

it("uses the fresh complete index page on a return visit", async () => {
  const search = { keywords: ["sample"], mode: "exact" as const };
  let total = 12;
  const calls = installFetch({
    "/files": filesHandler(1),
    "/search/index": () => jsonResponse({ status: "ready", doc_count: 100 }),
    "/search/count": () => jsonResponse({ items: [{ count: total, count_exact: true }] }),
    "/search/query": () =>
      jsonResponse({
        rows: Array.from({ length: total }, (_, i) => ({
          doc_id: i,
          collection: "files",
          locator: `/candidates/${i}`,
        })),
        page: { next_cursor: null, total: null, total_exact: false },
        truncated: false,
        elapsed_ms: 7,
      }),
  });
  route({ collection: { id: "search" }, search });
  renderWithClient(view());
  await settleAnnouncement();
  expect([shown(), spoken()]).toEqual(["12건", expect.stringMatching(/^12건/)]);
  route({ collection: { id: "files" }, search: undefined });
  await settleAnnouncement();
  await advance(31_000);
  total = 3;
  route({ collection: { id: "search" }, search });
  await settleAnnouncement();
  expect(calls.filter((c) => c.url.includes("/search/count"))).toHaveLength(1);
  expect(calls.filter((c) => c.url.includes("/search/query"))).toHaveLength(2);
  expect([shown(), aria(), spoken()]).toEqual(["3건", "4", expect.stringMatching(/^3건/)]);
});

it("recounts an incomplete page when its cached aggregate belongs to another index build", async () => {
  const search = { keywords: ["sample"], mode: "exact" as const };
  let build = "first";
  const { promise: counting, resolve: release } = deferred();
  const calls = installFetch({
    "/files": filesHandler(1),
    "/search/index": () => jsonResponse({ status: "ready", doc_count: 100 }),
    "/search/count": async () => {
      if (build === "second") await counting;
      return jsonResponse({
        index: { build_id: build },
        items: [{ count: build === "first" ? 12 : 3, count_exact: true }],
      });
    },
    "/search/query": () =>
      jsonResponse({
        index: { build_id: build },
        rows: [],
        page: { next_cursor: null },
        truncated: true,
        elapsed_ms: 7,
      }),
  });
  route({ collection: { id: "search" }, search });
  renderWithClient(view());
  await settleAnnouncement();
  expect(spoken()).toMatch(/^12건/);
  route({ collection: { id: "files" }, search: undefined });
  await settleAnnouncement();
  await advance(31_000);
  build = "second";
  route({ collection: { id: "search" }, search });
  await settleAnnouncement();
  expect([aria(), spoken()]).toEqual(["-1", ""]);
  await act(async () => release());
  await settleAnnouncement();
  expect(calls.filter((call) => call.url.includes("/search/count"))).toHaveLength(2);
  expect([aria(), spoken()]).toEqual(["4", expect.stringMatching(/^3건/)]);
});

it("keeps the capped analysis total unknown", async () => {
  const filters = useFilterStore.getState().filters;
  const source = "logfile-transaction";
  const sort = { key: "details.lsn", order: "asc" as const };
  route({ collection: { id: "analysis", kind: "ntfs-meta", analysisId: "job-1" }, sort });
  useFilterStore.setState({
    filters: { ...filters, columns: [{ col: "f:source", op: ":", value: source }] },
  });
  const calls = installFetch({
    "/analyses/job-1/rows": () =>
      jsonResponse({
        rows: [0, 1].map((i) => ({ record_index: i, details: { lsn: i, source } })),
        matched: 2,
        record_count: 10,
        pagination: {
          filtered: true,
          total: 2,
          matched: 2,
          has_more: false,
          details_filter: { source: [source], truncated: true, scan_cap: 2 },
        },
        sort: { ...sort, status: "ready", progress: 1 },
      }),
  });
  try {
    renderWithClient(view());
    await settleAnnouncement();
    expect(calls.some((c) => c.url.includes("source=logfile-transaction") && c.url.includes("sort="))).toBe(
      true,
    );
    expect([aria(), spoken()]).toEqual(["-1", expect.stringMatching(/^정렬:(?!.*전체)/)]);
    expect(screen.getByTestId("grid-footer-total").textContent).toBe("불러온 2건");
  } finally {
    cleanup();
    useFilterStore.setState({ filters });
  }
});

it("announces the new filtered result after a rejected sort", async () => {
  route({
    collection: { id: "artifacts", kind: "windows-prefetch" },
    sort: { key: "details.run_count", order: "asc" },
  });
  const sorted = sortedArtifactsHandler({ total: 12, unsupported: ["details.run_count"] });
  installFetch({
    "/artifacts": (url, init) =>
      url.searchParams.get("q")
        ? jsonResponse({ artifacts: { "windows-prefetch": { artifacts: [], total: 0 } } })
        : sorted(url, init),
  });
  renderWithClient(view());
  await settleAnnouncement();
  expect(screen.getByTestId("grid-sort-status").textContent).toMatch(/전체 정렬을 할 수 없습니다/);
  expect(useGridLocalStore.getState().route.sort).toBeUndefined();
  route({ q: "synthetic absent" });
  await settleAnnouncement();
  expect([shown(), spoken()]).toEqual(["0건", expect.stringMatching(/^0건/)]);
  expect(screen.getByTestId("grid-sort-status").textContent).toMatch(/전체 정렬을 할 수 없습니다/);
});

it("waits when the review marks used by both search endpoints were limited", async () => {
  route({ collection: { id: "search" }, search: { keywords: ["review:relevant"], mode: "exact" } });
  installFetch({
    "/search/index": () => jsonResponse({ status: "ready", doc_count: 20 }),
    "/search/count": () => jsonResponse({ items: [{ count: 1, count_exact: true }] }),
    "/search/query": () =>
      jsonResponse({
        rows: [{ doc_id: 1, collection: "artifacts", kind: "eventlog", locator: "/artifacts/0" }],
        truncated: true,
        truncated_reason: "리뷰 표시가 50,000건을 넘어 최근 50,000건만 반영했습니다",
        page: { total: null, total_exact: false, next_cursor: null },
        elapsed_ms: 7,
      }),
  });
  renderWithClient(view());
  await settleAnnouncement();
  expect([aria(), spoken()]).toEqual(["-1", ""]);
});

it("keeps delivered sort feedback quiet when only its count changes", async () => {
  const { runs, runsStatus } = useAppStore.getState();
  route({ collection: artifacts, sort: serverSort });
  let total = 12;
  installFetch({
    "/artifacts": (url, init) => sortedArtifactsHandler({ total })(url, init),
    "/tree": () => jsonResponse({ nodes: [] }),
  });
  const { messages, stop } = recordPoliteMessages();
  const grid = renderWithClient(view());
  try {
    await settleAnnouncement();
    total = 3;
    refreshImportedRun();
    await settleAnnouncement();
    expect(shown()).toBe("3건");
    expect(screen.getByTestId("grid-sort-status").textContent).toContain("전체 3건");
    expect(messages).toEqual(["정렬: 실행 횟수 오름차순 (전체 12건)"]);
  } finally {
    stop();
    grid.unmount();
    useAppStore.setState({ runs, runsStatus });
  }
});

it("replaces sort feedback that another announcement displaced before publication", async () => {
  const { runs, runsStatus } = useAppStore.getState();
  route({ collection: artifacts, sort: serverSort });
  let total = 12;
  installFetch({
    "/artifacts": (url, init) => sortedArtifactsHandler({ total })(url, init),
    "/tree": () => jsonResponse({ nodes: [] }),
  });
  const { messages, stop } = recordPoliteMessages();
  const grid = renderWithClient(view());
  try {
    await advance(10);
    expect(shown()).toBe("12건");
    act(() => {
      announce("다른 작업을 완료했습니다.");
    });
    await settleAnnouncement();
    total = 3;
    refreshImportedRun();
    await settleAnnouncement();
    expect(messages).toEqual(["다른 작업을 완료했습니다.", "정렬: 실행 횟수 오름차순 (전체 3건)"]);
  } finally {
    stop();
    grid.unmount();
    useAppStore.setState({ runs, runsStatus });
  }
});

it("does not announce zero when the final cursor belongs to an incomplete index", async () => {
  route({ collection: { id: "search" }, search: { keywords: ["absent"], mode: "exact" } });
  const index = { build_id: "partial", stale: true };
  installFetch({
    "/search/index": () => jsonResponse({ status: "stale", doc_count: 30 }),
    "/search/count": () => jsonResponse({ index, items: [{ count: 0, count_exact: false }] }),
    "/search/query": () =>
      jsonResponse({ index, rows: [], page: { total: null, total_exact: false, next_cursor: null } }),
  });
  renderWithClient(view());
  await settleAnnouncement();
  expect([aria(), spoken()]).toEqual(["-1", ""]);
});

it("does not claim an exact count while the index cannot settle the times of the listing", async () => {
  route({ collection: { id: "search" }, search: { keywords: ["absent"], mode: "exact" } });
  const index = { build_id: "times", stale: false };
  installFetch({
    "/search/index": () => jsonResponse({ status: "ready", doc_count: 30 }),
    "/search/count": () => jsonResponse({ index, items: [{ count: null, count_exact: false }] }),
    "/search/query": () =>
      jsonResponse({
        index,
        rows: [],
        page: { total: null, total_exact: false, times_uncertain: true, next_cursor: null },
      }),
  });
  renderWithClient(view());
  await settleAnnouncement();
  expect([aria(), spoken()]).toEqual(["-1", ""]);
});

it("holds both visible and spoken zero while a note predicate waits for review data", async () => {
  const filters = useFilterStore.getState().filters;
  const { promise, resolve } = deferred();
  route({ collection: { id: "files" } });
  useFilterStore.setState({ filters: { ...filters, notes: true } });
  installFetch({
    "/files": filesHandler(1),
    "/review-map": async () => {
      await promise;
      return jsonResponse({
        marks: [
          { collection: "files", locator: "/candidates/0", kind: "", tags: [], note: "found", version: 1 },
        ],
      });
    },
  });
  try {
    renderWithClient(view());
    await settleAnnouncement();
    expect(shown()).not.toBe("0건");
    expect(spoken()).toBe("");
    expect(screen.getByTestId("grid-empty").textContent).toContain("검토 정보를 확인");
    await act(async () => resolve());
    await settleAnnouncement();
    expect([shown(), spoken()]).toEqual(["1건", expect.stringMatching(/^1건/)]);
  } finally {
    resolve();
    cleanup();
    useFilterStore.setState({ filters });
  }
});

it("discloses the missing kind instead of displaying an exact count or a scan cap", async () => {
  installFetch({
    "/artifacts": () =>
      jsonResponse({
        artifacts: {
          browser: {
            artifacts: [{ path: "e", artifact_type: "browser-visit", details: {} }],
            record_count: 1,
          },
          eventlog: {
            artifacts: [],
            records_status: "missing-output",
            record_count: null,
            pagination: { truncated: true },
          },
        },
      }),
  });
  renderWithClient(<DataGrid collection={{ id: "artifacts" }} />);
  await advance(10);
  expect(screen.getByTestId("filter-result-count").textContent).toBe("1건 이상");
  expect(screen.getByText(/결과 파일이 없어/)).toBeTruthy();
  expect(screen.queryByText(TRUNCATED_NOTICE)).toBeNull();
});
