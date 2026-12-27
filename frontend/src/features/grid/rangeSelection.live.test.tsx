import { act, cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { LiveRegion } from "../../a11y";
import { ANNOUNCE_DEBOUNCE_MS, ANNOUNCE_HOLD_MS, resetAnnouncer } from "../../a11y/announcer";
import { useAppStore } from "../../state/store";
import { openStage } from "../stages/stages";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import {
  deferred,
  filesHandler,
  installFetch,
  mockLayout,
  renderWithClient,
  resetGridStore,
  WAIT_FOR,
} from "./testSupport";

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
    const { promise: laterPages, resolve: release } = deferred();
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
  // WHY: each wait below may take WAIT_FOR (5 s) for the announcer's source record of the range; the default 5 s test limit ended the test before any of them could report what was missing.
  20_000,
);

const cappedRange = "범위가 커서 5,000행까지 불러와 선택합니다";

async function renderPendingRange() {
  const files = filesHandler(6000);
  const { promise: laterPages, resolve: release } = deferred();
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
  // WHY: only the announcer's timers are under test; a faked Intl wraps every timestamp formatter the 5,000-row grid builds, multiplying CPU per evidence row while every format call passes its own Date.
  vi.useFakeTimers({ toNotFake: ["Intl"] });
  return {
    extend: () => fireEvent.keyDown(first, { key: "End", shiftKey: true }),
    region: screen.getByTestId("live-polite"),
    release,
  };
}

const advance = (ms: number) => act(() => vi.advanceTimersByTime(ms));

// WHY: these drive up to 5,000 evidence rows through the real grid twice (StrictMode) after a WAIT_FOR (5 s) wait for the first row; on a loaded host that CPU work alone passed the default 5 s test limit, which also left the first-row wait unable to report what was missing.
const PENDING_RANGE_BUDGET_MS = 20_000;

it.each(["Escape", "replacement"])(
  "withdraws a pending range on %s before pages arrive",
  async (action) => {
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
  },
  PENDING_RANGE_BUDGET_MS,
);

it.each([0, 160])(
  "keeps the stage first when Shift+End follows it by %ims",
  async (delay) => {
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
  },
  PENDING_RANGE_BUDGET_MS,
);

it(
  "Shift-click over unloaded pages selects the whole span once the pages arrive",
  async () => {
    const files = filesHandler(1000);
    const { promise: middle, resolve: release } = deferred();
    installFetch({
      "/files": async (url, init) => {
        const offset = Number(url.searchParams.get("offset"));
        if (offset === 250 || offset === 500) await middle;
        return files(url, init);
      },
    });
    renderWithClient(<DataGrid />);
    try {
      const first = await waitFor(() => {
        const row = document.querySelector<HTMLElement>('[role="row"][data-index="0"]');
        if (!row) throw new Error("Waiting for the first file");
        return row;
      }, WAIT_FOR);
      fireEvent.mouseDown(first, { button: 0 });
      // WHY: End moves the evidence cursor and its range anchor. Scrolling leaves the first row as the anchor.
      const grid = screen.getByRole("grid");
      const body = grid.querySelector(".grid-body") as HTMLElement;
      Object.defineProperty(grid, "scrollTop", {
        configurable: true,
        value: Number.parseFloat(body.style.height) - grid.offsetHeight,
      });
      fireEvent.scroll(grid);
      const last = await waitFor(() => {
        const row = document.querySelector<HTMLElement>('[data-index="999"][data-row-key]');
        if (!row) throw new Error("the last page is not loaded yet");
        return row;
      }, WAIT_FOR);
      fireEvent.mouseDown(last, { button: 0, shiftKey: true });
      expect(useGridLocalStore.getState().selectedKeys.size).toBeLessThan(1000);
      await act(async () => release());
      await waitFor(() => expect(useGridLocalStore.getState().selectedKeys.size).toBe(1000), WAIT_FOR);
    } finally {
      release();
    }
  },
  PENDING_RANGE_BUDGET_MS,
);
