import { act, cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { LiveRegion } from "../../a11y";
import { ANNOUNCE_DEBOUNCE_MS, ANNOUNCE_HOLD_MS, resetAnnouncer } from "../../a11y/announcer";
import type { CollectionQuery } from "../../contracts/collection";
import { useAppStore } from "../../state/store";
import { resetSearchCursors } from "../search/rows";
import { openStage } from "../stages/stages";
import { useGridLocalStore } from "./adapter";
import { collectionQueryKey } from "./collectionQueryKey";
import { DataGrid } from "./DataGrid";
import {
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
  WAIT_FOR,
} from "./testSupport";
import { PAGE_SIZE } from "./useCollectionQuery";

/* WHY: each case chains several WAIT_FOR-bounded waits (5 s each); the 5 s default test bound was
   shorter than their sum, and full-suite run evidence showed these cases failing under load. */
vi.setConfig({ testTimeout: 30_000 });

let restoreLayout: () => void;
beforeEach(() => {
  resetGridStore();
  resetAnnouncer();
  restoreLayout = mockLayout();
});
afterEach(() => {
  cleanup();
  resetAnnouncer();
  restoreLayout();
  vi.unstubAllGlobals();
});

it.each([
  { total: 1000, explanation: "범위 1,000행의 목록을 불러오는 중입니다", count: 1000 },
  { total: 6000, explanation: "범위가 커서 5,000행까지 불러와 선택합니다", count: 5000 },
])(
  "announces why Shift+End loads a range before its selected count ($total rows)",
  async ({ total, explanation, count }) => {
    const files = filesHandler(total);
    let release!: () => void;
    const laterPages = new Promise<void>((resolve) => {
      release = resolve;
    });
    installFetch({
      "/files": async (url, init) => {
        if (Number(url.searchParams.get("offset")) >= 250) await laterPages;
        return files(url, init);
      },
    });
    renderWithClient(
      <StrictMode>
        <DataGrid />
        <LiveRegion />
      </StrictMode>,
    );
    const region = screen.getByTestId("live-polite");
    try {
      const first = await waitFor(() => {
        const row = document.querySelector<HTMLElement>('[role="row"][data-index="0"]');
        if (!row) throw new Error("Waiting for the first file");
        return row;
      }, WAIT_FOR);
      fireEvent.keyDown(first, { key: "End", shiftKey: true });
      expect(useGridLocalStore.getState().selectedKeys.size).toBe(250);
      await waitFor(() => expect(region.textContent).toMatch(/^(범위|선택)/), WAIT_FOR);
      expect(region.textContent?.trim()).toBe(explanation);

      await act(async () => release());
      await waitFor(
        () => expect(region.textContent?.trim()).toBe(`선택 ${count.toLocaleString("ko-KR")}건`),
        WAIT_FOR,
      );
      fireEvent.keyDown(screen.getByRole("grid"), { key: "Escape" });
      expect(region.textContent).toBe("");
    } finally {
      release();
    }
  },
);

const cappedRange = "범위가 커서 5,000행까지 불러와 선택합니다";

async function renderPendingRange() {
  const files = filesHandler(6000);
  let release!: () => void;
  const laterPages = new Promise<void>((resolve) => {
    release = resolve;
  });
  installFetch({
    "/files": async (url, init) => {
      if (Number(url.searchParams.get("offset")) >= 250) await laterPages;
      return files(url, init);
    },
  });
  renderWithClient(
    <StrictMode>
      <DataGrid />
      <LiveRegion />
    </StrictMode>,
  );
  const first = await waitFor(() => {
    const row = document.querySelector<HTMLElement>('[role="row"][data-index="0"]');
    if (!row) throw new Error("Waiting for the first file");
    return row;
  }, WAIT_FOR);
  const region = screen.getByTestId("live-polite");
  /* WHY: the first page's count sentence ("6,000건 · 파일 · …ms", an ordinary polite artifact count) is
     debounced on real timers, so whether it was still queued or already shown when the range began
     depended on suite load; the setup waits for it, then starts every case from an empty live region. */
  await waitFor(() => expect(region.textContent).toContain("6,000건"), WAIT_FOR);
  act(() => resetAnnouncer());
  vi.useFakeTimers();
  return {
    extend: () => fireEvent.keyDown(first, { key: "End", shiftKey: true }),
    region,
    release,
  };
}

const advance = (ms: number) => act(() => vi.advanceTimersByTime(ms));

it.each(["Escape", "replacement"])("withdraws a pending range on %s before pages arrive", async (action) => {
  const { extend, region, release } = await renderPendingRange();
  try {
    extend();
    const store = useGridLocalStore.getState();
    expect(store.selectedKeys.size).toBe(250);
    if (action === "Escape") fireEvent.keyDown(screen.getByRole("grid"), { key: "Escape" });
    else act(() => store.select([...store.selectedKeys].slice(0, 2)));

    advance(350);
    expect(region.textContent?.trim()).toBe(action === "Escape" ? "" : "선택 2건");
    await act(async () => release());
    advance(2000);
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(action === "Escape" ? 0 : 2);
  } finally {
    release();
    vi.useRealTimers();
  }
});

it.each([0, 160])("keeps the stage first when Shift+End follows it by %ims", async (delay) => {
  const { extend, region, release } = await renderPendingRange();
  const previousRoute = useAppStore.getState().route;
  try {
    act(() => {
      useAppStore.setState({ route: { runId: "run-1", collection: "process" } });
      openStage("explore");
    });
    advance(delay);
    extend();
    advance(350);
    expect(region.textContent?.trim()).toBe("단계: 탐색");
    const stageExpires = ANNOUNCE_DEBOUNCE_MS.polite + ANNOUNCE_HOLD_MS;
    advance(stageExpires - delay - 350 - 1);
    expect(region.textContent?.trim()).toBe("단계: 탐색");
    advance(1);
    expect(region.textContent?.trim()).toBe(cappedRange);

    await act(async () => release());
    await act(() => vi.advanceTimersByTimeAsync(2000));
    expect(region.textContent?.trim()).toBe("선택 5,000건");
  } finally {
    release();
    useAppStore.setState({ route: previousRoute });
    vi.useRealTimers();
  }
});

const search: NonNullable<CollectionQuery["search"]> = { keywords: ["range-fixture"], mode: "exact" };
const searchPages = collectionQueryKey(
  "run-1",
  { ref: { id: "search" }, search, offset: 0, limit: PAGE_SIZE },
  PAGE_SIZE,
);

function renderIndexedHits(total: number, buildAt: (offset: number) => string | Promise<string>) {
  resetSearchCursors();
  useGridLocalStore.getState().setRoute({ collection: { id: "search" }, search });
  installFetch({
    "/search/query": async (_url, init) => {
      const body: { page: { limit: number; cursor?: string } } = JSON.parse(String(init?.body));
      const start = Number(body.page.cursor ?? 0);
      const build = await buildAt(start);
      const end = Math.min(start + body.page.limit, total);
      return jsonResponse({
        index: { build_id: build },
        rows: Array.from({ length: end - start }, (_, i) => ({
          doc_id: start + i,
          collection: "docs",
          locator: `/candidates/${start + i}`,
          title: `${build}-${start + i}`,
        })),
        page: { next_cursor: end < total ? String(end) : null },
      });
    },
  });
  return renderWithClient(<DataGrid />);
}

it.each([
  { gesture: "Shift-click", build: "A", selected: [0, 1, 2, 3, 4] },
  { gesture: "Shift-click", build: "B", selected: [] },
  { gesture: "Shift+End", build: "A", selected: [0, 1, 2, 3, 4] },
  { gesture: "Shift+End", build: "B", selected: [] },
])(
  "$gesture applies a checkbox anchor from build A to build $build only if still valid",
  async ({ gesture, build, selected }) => {
    let currentBuild = "A";
    const { client } = renderIndexedHits(5, () => currentBuild);
    fireEvent.click(await screen.findByRole("checkbox", { name: "A-0 선택" }, WAIT_FOR));
    const grid = screen.getByRole("grid");
    fireEvent.keyDown(grid, { key: "ArrowDown" });

    if (build !== currentBuild) {
      currentBuild = build;
      await act(() => client.invalidateQueries({ queryKey: searchPages }));
      await screen.findByRole("checkbox", { name: `${build}-0 선택`, checked: false }, WAIT_FOR);
    }
    if (gesture === "Shift-click") {
      fireEvent.mouseDown(screen.getByRole("row", { name: new RegExp(`${build}-4 선택`) }), {
        shiftKey: true,
      });
    } else {
      fireEvent.keyDown(grid, { key: "End", shiftKey: true });
    }

    expect(
      screen.queryAllByRole("checkbox", { checked: true }).map((box) => box.getAttribute("aria-label")),
    ).toEqual(selected.map((i) => `${build}-${i} 선택`));
  },
);

it("keeps both existing checks when an additive range's anchor has moved", async () => {
  const { client } = renderIndexedHits(5, () => "A");
  fireEvent.click(await screen.findByRole("checkbox", { name: "A-0 선택" }, WAIT_FOR));
  fireEvent.click(screen.getByRole("checkbox", { name: "A-4 선택" }));
  const query = [...searchPages, "page", 0];
  await act(async () => {
    client.setQueryData<{ rows: readonly { title?: string }[] }>(query, (previous) =>
      previous ? { ...previous, rows: [...previous.rows].reverse() } : undefined,
    );
  });
  await waitFor(() => {
    expect(screen.getAllByRole("checkbox", { name: /^A-/ })[0]?.getAttribute("aria-label")).toBe("A-4 선택");
  }, WAIT_FOR);
  fireEvent.mouseDown(screen.getByRole("row", { name: /A-0 선택/ }), { ctrlKey: true, shiftKey: true });
  expect(
    screen.queryAllByRole("checkbox", { checked: true }).map((box) => box.getAttribute("aria-label")),
  ).toEqual(["A-4 선택", "A-0 선택"]);
});

it.each(["A", "B"])(
  "fills a pending indexed range only when the returning middle page (build %s) matches the anchor",
  async (middleBuild) => {
    const total = PAGE_SIZE * 2 + 1;
    let holdMiddle = false;
    let release: (() => void) | undefined;
    const laterPage = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { client } = renderIndexedHits(total, async (offset) => {
      if (!holdMiddle || offset !== PAGE_SIZE) return "A";
      await laterPage;
      return middleBuild;
    });
    const middlePage = [...searchPages, "page", 1];
    const grid = screen.getByRole("grid");
    try {
      fireEvent.click(await screen.findByRole("checkbox", { name: "A-0 선택" }, WAIT_FOR));
      await waitFor(() => {
        expect(client.getQueryState(middlePage)?.status).toBe("success");
        expect(screen.queryByTestId("grid-footer-loading")).toBeNull();
      }, WAIT_FOR);

      fireEvent.keyDown(grid, { key: "End" });
      await waitFor(() => expect(grid.getAttribute("aria-rowcount")).toBe(String(total + 1)), WAIT_FOR);
      await screen.findByRole("checkbox", { name: `A-${total - 2} 선택` }, WAIT_FOR);

      // WHY: The pending range must encounter evidence from a page rebuilt after the original selection.
      holdMiddle = true;
      await act(async () => {
        void client.resetQueries({ queryKey: middlePage, exact: true });
      });
      await waitFor(
        () => expect(screen.queryByRole("checkbox", { name: `A-${total - 2} 선택` })).toBeNull(),
        WAIT_FOR,
      );
      fireEvent.keyDown(grid, { key: "End", shiftKey: true });
      expect(useGridLocalStore.getState().selectedKeys.size).toBe(PAGE_SIZE + 1);

      fireEvent.keyDown(grid, { key: "ArrowUp" });
      await act(async () => release?.());
      await screen.findByRole("checkbox", { name: `${middleBuild}-${total - 2} 선택` }, WAIT_FOR);

      const expected = Array.from({ length: total }, (_, i) => i)
        .filter((i) => middleBuild === "A" || i < PAGE_SIZE || i === total - 1)
        .map((i) => `docs:/candidates/${i}@A`);
      expect([...useGridLocalStore.getState().selectedKeys]).toEqual(expected);
    } finally {
      release?.();
    }
  },
);
