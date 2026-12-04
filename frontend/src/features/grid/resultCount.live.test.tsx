import { act, cleanup, screen } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { LiveRegion } from "../../a11y";
import { ANNOUNCE_DEBOUNCE_MS, ANNOUNCE_HOLD_MS, resetAnnouncer } from "../../a11y/announcer";
import { useAppStore } from "../../state/store";
import { openStage } from "../stages/stages";
import { DataGrid } from "./DataGrid";
import {
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "./testSupport";

let restoreLayout: () => void;
const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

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
  let release!: () => void;
  const folderReady = new Promise<void>((resolve) => {
    release = resolve;
  });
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
    expect(polite.textContent).toMatch(/^12건 · 파일 ·/);
    rerender(view("folder"));
    expect(polite.textContent).toBe("");
    await act(async () => release());
    await advance(10);
    await advance(ANNOUNCE_DEBOUNCE_MS.polite);
    expect(polite.textContent).toMatch(/^3건 · 파일 ·/);
  } finally {
    release();
  }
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
  expect(screen.getByText(/목록을 불러오지 못했습니다.*synthetic/)).toBeTruthy();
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
