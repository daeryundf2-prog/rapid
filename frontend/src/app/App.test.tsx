import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAppStore, useAppStore } from "../state/store";
import { App } from "./App";
import { registerAppSlots } from "./registerSlots";

beforeAll(() => {
  // jsdom lacks ResizeObserver (react-resizable-panels).
  if (!("ResizeObserver" in window)) {
    class RO {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
    Object.assign(window, { ResizeObserver: RO });
    Object.assign(globalThis, { ResizeObserver: RO });
  }
  registerAppSlots();
});

beforeEach(() => {
  window.history.replaceState(null, "", "/v2/");
  resetAppStore({ route: { runId: null, collection: null } });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const run = {
        run_id: "run-aaaaaaaa",
        status: "running",
        created_at: new Date().toISOString(),
        request: { root: "D:/evidence/case1.E01", mode: "hacking" },
        progress: {
          stage: "artifacts",
          completed_count: 3,
          total_count: 8,
          error_count: 1,
          running: ["evtx"],
        },
      };
      const path = String(url).split("?")[0] ?? "";
      const body =
        path === "/api/runs"
          ? { runs: [run] }
          : path === "/api/runs/run-aaaaaaaa"
            ? {
                ...run,
                progress: {
                  status: "running",
                  stage: "artifacts",
                  completed_stages: [{ stage: "inventory", completed_at: new Date().toISOString() }],
                  providers: {
                    evtx: { status: "running" },
                    registry: { status: "completed", duration_ms: 1200 },
                  },
                  completed_count: 3,
                  total_count: 8,
                  error_count: 1,
                },
              }
            : path.endsWith("/review-counts") || path.includes("case-db/review")
              ? { by_status: {}, report_candidates: 0 }
              : path.endsWith("/output-files")
                ? {
                    files: [
                      { name: "summary.json", path: "D:/out/summary.json", size: 2048, download_url: "/x" },
                    ],
                  }
                : {};
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderApp() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <App />
    </QueryClientProvider>,
  );
}

describe("App shell", () => {
  it("waits for the initial runs response before loading the workbench", async () => {
    const requests: string[] = [];
    const originalFetch = window.fetch;
    let resolveRuns: (response: Response) => void = () => {
      throw new Error("The runs request was not registered");
    };
    const runs = new Promise<Response>((resolve) => {
      resolveRuns = resolve;
    });
    vi.stubGlobal("fetch", (url: string, init?: RequestInit) => {
      requests.push(url);
      return url === "/api/runs" ? runs : originalFetch(url, init);
    });
    renderApp();
    await waitFor(() => expect(requests).toContain("/api/runs"));
    expect(requests).toEqual(["/api/runs"]);
    expect(screen.queryByTestId("landing")).toBeNull();
    resolveRuns(Response.json({ runs: [] }));
    await screen.findByTestId("landing");
    await waitFor(() => expect(requests).toContain("/api/whoami"));
  });

  it.each(["landing", "palette"])("submits one sample run when started from the %s first", async (first) => {
    let finish!: (response: Response) => void;
    const reply = new Promise<Response>((resolve) => {
      finish = resolve;
    });
    const sampleRequest = vi.fn(() => reply);
    const otherRequests = window.fetch;
    vi.stubGlobal("fetch", (url: string, init?: RequestInit) =>
      url === "/api/sample-case/run" && init?.method === "POST" ? sampleRequest() : otherRequests(url, init),
    );
    renderApp();
    const landingButton = await screen.findByRole("button", { name: "샘플" });
    const chooseFromPalette = () => {
      fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
      const input = screen.getByRole("combobox", { name: "명령 또는 검색어" });
      fireEvent.change(input, { target: { value: "샘플 케이스 실행" } });
      fireEvent.keyDown(input, { key: "Enter" });
    };

    if (first === "landing") {
      fireEvent.click(landingButton);
      chooseFromPalette();
    } else {
      chooseFromPalette();
      fireEvent.click(landingButton);
    }

    expect(sampleRequest).toHaveBeenCalledTimes(1);
    expect(landingButton.getAttribute("aria-busy")).toBe("true");
    await act(async () => finish(Response.json({ run: { run_id: "sample-run" } })));
    expect(window.location.hash).toBe("#/case/sample-run/intake");
  });

  it("opens files after the live inventory is ready without reading an unfinished review map", async () => {
    const requests: string[] = [];
    let inventoryReady = false;
    const fallback = window.fetch;
    vi.stubGlobal("fetch", (url: string, init?: RequestInit) => {
      const path = new URL(url, "http://localhost").pathname;
      requests.push(path);
      if (path === "/api/runs/run-aaaaaaaa/tree") {
        return Promise.resolve(
          Response.json({
            run_id: "run-aaaaaaaa",
            nodes: [],
            live: { run_status: "running", files_available: inventoryReady },
          }),
        );
      }
      if (path === "/api/runs/run-aaaaaaaa/files") {
        return Promise.resolve(
          inventoryReady
            ? Response.json({
                candidates: [{ name: "quartz-proof.txt", path: "D:/evidence/quartz-proof.txt" }],
                total: 1,
              })
            : Response.json({ detail: "pending inventory" }, { status: 409 }),
        );
      }
      return fallback(url, init);
    });
    renderApp();

    act(() => useAppStore.getState().navigate({ runId: "run-aaaaaaaa", collection: "files" }));
    /* WHY: the files and process stages are lazy chunks that a loaded full suite took over 1 s to load,
       so each check of these artifact views gets a 5 s bound instead of the default. */
    const loaded = { timeout: 5000 };
    await waitFor(() => {
      expect(document.querySelector(".live-files-wait, .grid-error-card")).not.toBeNull();
    }, loaded);
    expect(requests).not.toContain("/api/runs/run-aaaaaaaa/files");
    expect(requests).not.toContain("/api/runs/run-aaaaaaaa/review-map");

    inventoryReady = true;
    act(() => useAppStore.getState().navigate({ runId: "run-aaaaaaaa", collection: "process" }));
    await screen.findByTestId("process-page", {}, loaded);
    act(() => useAppStore.getState().navigate({ runId: "run-aaaaaaaa", collection: "files" }));
    await screen.findByRole("grid", {}, loaded);
    await waitFor(() => expect(requests).toContain("/api/runs/run-aaaaaaaa/files"), loaded);
    expect(requests).not.toContain("/api/runs/run-aaaaaaaa/review-map");
  }, 30_000);

  it("renders the landmarks, skip link and live status bar", async () => {
    renderApp();
    act(() => useAppStore.getState().navigate({ runId: "run-aaaaaaaa", collection: "files" }));
    // The top bar is the page banner (feature <header>s live inside sectioning elements).
    const topbar = await screen.findByTestId("topbar");
    expect(topbar.tagName).toBe("HEADER");
    expect(topbar.closest("article, aside, main, nav, section")).toBeNull();
    expect(screen.getByRole("navigation", { name: "탐색 트리" })).toBeTruthy();
    const main = screen.getByRole("main");
    expect(main.id).toBe("main");
    expect(main.getAttribute("tabindex")).toBe("-1");
    expect(screen.getByRole("complementary", { name: "뷰어 패널" })).toBeTruthy();
    expect(screen.getByRole("contentinfo")).toBeTruthy();
    expect(document.querySelector("a.skip-link")).toBeTruthy();
    await waitFor(() => expect(screen.getByTestId("status-connection").textContent).toBe("연결됨"));
  });

  it("top bar: brand mark, case, search with its options inside, ⌘K, then only colour mode + help (S7)", async () => {
    renderApp();
    // The global search is offered once a case is open (review #14).
    expect((await screen.findByTestId("topbar")).querySelector(".global-search")).toBeNull();
    act(() => useAppStore.getState().navigate({ runId: "run-aaaaaaaa", collection: "files" }));
    const topbar = screen.getByTestId("topbar");
    expect(topbar.querySelector(".brand .brand-mark")).toBeTruthy();
    expect(topbar.textContent).toContain("RapidForensic");
    // Search options are folded into the search field.
    const search = topbar.querySelector(".global-search") as HTMLElement;
    expect(search.querySelector('[aria-label="검색 옵션"]')).toBeTruthy();
    expect(screen.getByTestId("palette-button").getAttribute("aria-keyshortcuts")).toBe("Control+K");
    const actions = topbar.querySelector(".topbar-actions") as HTMLElement;
    expect(Array.from(actions.querySelectorAll("button")).map((b) => b.dataset.testid)).toEqual([
      "theme-menu",
      "help-button",
    ]);
    // 리뷰보드 / 보고 are rail stages; density lives in the grid's column menu.
    for (const gone of ["review-board-button", "report-button", "density-toggle"])
      expect(screen.queryByTestId(gone)).toBeNull();
  });

  it("without a case the body is the landing card: start actions and recent cases (S10)", async () => {
    renderApp();
    const landing = await screen.findByTestId("landing");
    expect(screen.getByRole("main").contains(landing)).toBe(true);
    expect(screen.queryByRole("navigation", { name: "탐색 트리" })).toBeNull();
    expect(screen.queryByRole("complementary", { name: "뷰어 패널" })).toBeNull();
    expect(screen.getByRole("heading", { level: 1, name: "RapidForensic" })).toBeTruthy();
    for (const name of ["케이스 만들기", "케이스 열기", "케이스 없이 빠른 런", "샘플"])
      expect(screen.getByRole("button", { name })).toBeTruthy();
    const recent = await screen.findByRole("link", { name: /case1\.E01/ });
    expect(recent.getAttribute("href")).toBe("#/case/run-aaaaaaaa/intake");
  });

  it("접수 · 처리 · 보고 are two columns; the viewer appears on 탐색 · 검토 only (S9)", async () => {
    renderApp();
    await screen.findByTestId("topbar");
    const shell = screen.getByTestId("workbench-shell");
    for (const [collection, columns] of [
      ["intake", "two"],
      ["process", "two"],
      ["outputs", "two"],
      ["files", "three"],
      ["review", "three"],
    ] as const) {
      act(() => useAppStore.getState().navigate({ runId: "run-aaaaaaaa", collection }));
      expect(shell.getAttribute("data-columns"), collection).toBe(columns);
      const viewer = screen.queryByRole("complementary", { name: "뷰어 패널" });
      expect(Boolean(viewer), collection).toBe(columns === "three");
      expect(screen.getByTestId("tree-region")).toBeTruthy();
    }
  });

  it("routes from the case picker and shows run progress with cancel/retry state", async () => {
    renderApp();
    // The case picker is a combobox popover (review #5): open it, then pick the case row.
    const picker = await screen.findByTestId("case-picker");
    await waitFor(() => expect(picker.textContent).toContain("케이스 선택"));
    fireEvent.click(picker);
    const search = screen.getByRole("combobox", { name: "케이스 검색" });
    expect(document.activeElement).toBe(search);
    const options = within(screen.getByRole("listbox", { name: "케이스" })).getAllByRole("option");
    expect(options).toHaveLength(1);
    fireEvent.keyDown(search, { key: "Enter" });
    expect(window.location.hash).toBe("#/case/run-aaaaaaaa/intake");
    const status = await screen.findByTestId("status-run");
    expect(status.textContent).toContain("provider 3/8");
    expect(status.textContent).toContain("오류 1");
    // 취소 / 재시도 only show when they apply (review #8): a running run offers 취소 only.
    expect(screen.queryByTestId("run-retry")).toBeNull();
    expect(screen.getByTestId("run-cancel").getAttribute("aria-disabled")).toBeNull();
    // 접수 dashboard (S7) replaces the grid on the intake node: statuses with their subject (F9) on
    // top; the processing-details card is folded on a first visit.
    await waitFor(() => expect(screen.getByTestId("dash-status").textContent).toContain("처리 오류1"));
    const intake = screen.getByTestId("intake-pane");
    expect(intake.textContent).toContain("처리실행 중");
    expect(intake.textContent).toContain("케이스 처리 세부");
    expect(intake.textContent).toContain("런이 완료되면 표시됩니다.");
  });

  it("Ctrl K opens the palette and ? opens help through the single key map", async () => {
    renderApp();
    await screen.findByTestId("topbar");
    await act(async () => {
      fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    });
    expect(useAppStore.getState().paletteOpen).toBe(true);
    expect(screen.getByRole("dialog")).toBeTruthy();
    fireEvent.keyDown(screen.getByRole("combobox", { name: "명령 또는 검색어" }), { key: "Escape" });
    expect(useAppStore.getState().paletteOpen).toBe(false);
    await act(async () => {
      fireEvent.keyDown(document.body, { key: "?", shiftKey: true });
    });
    expect(useAppStore.getState().helpOpen).toBe(true);
  });

  it("global search routes to the search collection", async () => {
    renderApp();
    act(() => useAppStore.getState().navigate({ runId: "run-aaaaaaaa", collection: "files" }));
    const input = await screen.findByLabelText("이 런 전체에서 검색");
    fireEvent.change(input, { target: { value: "powershell" } });
    fireEvent.submit(input);
    expect(window.location.hash).toBe("#/case/run-aaaaaaaa/explore/search?q=powershell");
  });
});
