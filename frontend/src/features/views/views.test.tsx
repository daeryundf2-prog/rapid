// biome-ignore-all lint/a11y: tests drive ARIA widgets through their DOM roles
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import type { RunTree } from "../../api/runs";
import { ViewSwitch } from "../../app/ViewSwitch";
import { resetCommandRegistry } from "../../commands/registry";
import { verdictFlowCommands } from "../../commands/review";
import { CHOOSE_ROW_REASON, reviewScope, runVerdict, useVerdictPrefs } from "../../commands/verdict";
import type { CommandContext } from "../../contracts/command";
import { parseHash, serializeRoute } from "../../router";
import { dispatchShortcut } from "../../shortcuts";
import { resetAppStore, useAppStore } from "../../state/store";
import { useGridLocalStore } from "../grid/adapter";
import {
  expectBlob,
  installFetch,
  jsonResponse,
  mockLayout,
  queryWrapper,
  resetGridStore,
  gridRow as row,
} from "../grid/testSupport";
import { PAGE_SIZE } from "../grid/useCollectionQuery";
import { currentRowSource } from "../review/rowSource";
import { THUMB_SIZES, useViewPrefs } from "../review/viewPrefs";
import { effectiveView, viewAvailability, viewDisabledReason } from "./availability";
import { ChatView } from "./ChatView";
import { groupConversations, highlightParts, highlightTerms, isMessageRow } from "./chat";
import { HistogramView } from "./HistogramView";
import { barsFromRows, barsFromTree, rangeOf, rebucket, type TimelineHistogramPayload } from "./histogram";
import { ThumbnailView } from "./ThumbnailView";
import {
  loadPosterBlob,
  loadThumbBlob,
  POSTER_CONCURRENCY,
  THUMB_CONCURRENCY,
  THUMB_SIZE,
  useThumbsOff,
} from "./thumbnailBlobs";
import { createLimiter, gridMove, isImageRow, isTileRow, isVideoRow, sortThumbs } from "./thumbnails";
import { useToolbarLead } from "./toolbarSlot";
import { THUMB_AUTOLOAD_ROWS } from "./useThumbScan";

let restoreLayout: () => void = () => {};

/** 다음 행 / 이전 행 read the list, not the context; this is enough to call disabledReason. */
const VIEW_CTX: CommandContext = {
  runId: "run-1",
  collection: "files",
  selectedRowKeys: [],
  focusedRowKey: null,
  viewerHasTarget: true,
  runIsActive: false,
};

beforeEach(() => {
  resetCommandRegistry();
  resetAppStore();
  resetGridStore();
  restoreLayout = mockLayout(800, 600);
});

afterEach(() => {
  cleanup();
  restoreLayout();
  resetCommandRegistry();
  vi.unstubAllGlobals();
});

function renderQ(ui: React.ReactElement) {
  const { wrapper } = queryWrapper();
  return render(ui, { wrapper });
}

// --- availability -------------------------------------------------------------

describe("view availability matrix", () => {
  it("enables each view only on the nodes that can show it", () => {
    const matrix = (id: Parameters<typeof viewAvailability>[0]["id"], kind?: string) => {
      const a = viewAvailability({ id, kind });
      return (["columns", "thumbnails", "chat", "histogram"] as const).map((v) => (a[v] ? 0 : 1)).join("");
    };
    expect(matrix("files")).toBe("1101");
    expect(matrix("artifacts", "media-image")).toBe("1101");
    expect(matrix("artifacts", "synthetic-media")).toBe("1101");
    expect(matrix("artifacts", "kakaotalk-windows")).toBe("1011");
    expect(matrix("artifacts", "kakaotalk-macos")).toBe("1011");
    expect(matrix("artifacts", "mobile-export")).toBe("1011");
    // r2 M1: Teams·Slack·… desktop messenger rows (chat-message).
    expect(matrix("artifacts", "windows-messenger")).toBe("1011");
    expect(matrix("artifacts", "eventlog")).toBe("1001");
    expect(matrix("artifacts")).toBe("1001");
    expect(matrix("timeline")).toBe("1001");
    expect(matrix("docs")).toBe("1001");
    expect(matrix("search")).toBe("1001");
    expect(matrix("indicators")).toBe("1000");
    expect(matrix("review")).toBe("1000");
    expect(matrix("outputs")).toBe("1000");
    expect(matrix("intake")).toBe("1000");
    expect(matrix(null)).toBe("1000");
  });

  it("explains why a view is unavailable and falls back to the column view", () => {
    expect(viewDisabledReason("chat", { id: "files" })).toMatch(/카카오톡/);
    expect(viewDisabledReason("thumbnails", { id: "timeline" })).toMatch(/파일 노드/);
    expect(effectiveView("chat", { id: "files" })).toBe("columns");
    expect(effectiveView("thumbnails", { id: "files" })).toBe("thumbnails");
    expect(effectiveView(undefined, { id: "files" })).toBe("columns");
  });
});

// --- URL --------------------------------------------------------------------

describe("view= route parameter", () => {
  it("round-trips through parseHash / serializeRoute and omits the default", () => {
    for (const view of ["thumbnails", "chat", "histogram"] as const) {
      const hash = serializeRoute({ runId: "r", collection: "files", view });
      expect(hash).toContain(`view=${view}`);
      expect(parseHash(hash).view).toBe(view);
    }
    expect(serializeRoute({ runId: "r", collection: "files", view: "columns" })).toBe(
      "#/case/r/explore/files",
    );
    expect(parseHash("#/case/r/explore/files?view=columns").view).toBe("columns");
    const photos = { runId: "r", collection: "artifacts", kind: "media-image" } as const;
    expect(serializeRoute({ ...photos, view: "thumbnails" })).toBe("#/case/r/explore/artifacts/media-image");
    expect(serializeRoute({ ...photos, view: "columns" })).toContain("view=columns");
    expect(parseHash("#/case/r/explore/files?view=worldmap").view).toBeUndefined();
    const full = "#/case/r/explore/artifacts/mobile-export?q=%ED%9A%8C%EC%9D%98&view=chat";
    expect(serializeRoute(parseHash(full))).toBe(full);
  });
});

/** Stand-in for the DataGrid: renders the toolbar lead (the view switch) on its own toolbar line. */
function GridStub() {
  const lead = useToolbarLead();
  return (
    <div>
      <div data-testid="grid-stub-toolbar">{lead}</div>
      GRID
    </div>
  );
}

describe("ViewSwitch", () => {
  function routeTo(collection: "files" | "timeline" | "review", view?: "thumbnails" | "histogram") {
    act(() => useAppStore.getState().navigate({ runId: "run-1", collection, ...(view ? { view } : {}) }));
  }

  it("leaves out views the list cannot show and writes view= on switch", () => {
    installFetch({ "/timeline-histogram": () => jsonResponse({ parsed_events: 0, buckets: [] }) });
    useGridLocalStore.setState((s) => ({ route: { ...s.route, collection: { id: "timeline" } } }));
    routeTo("timeline");
    renderQ(
      <ViewSwitch>
        <GridStub />
      </ViewSwitch>,
    );
    expect(screen.getByText("GRID")).toBeTruthy();
    // Column view: the switch rides the grid's toolbar line (visual-polish S1), not a row of its own.
    const bar = screen.getByRole("toolbar", { name: "보기 전환" });
    expect(bar.closest('[data-testid="grid-stub-toolbar"]')).toBeTruthy();
    expect(screen.queryByRole("button", { name: "썸네일 보기" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "히스토그램 보기" }));
    expect(useAppStore.getState().route.view).toBe("histogram");
    expect(window.location.hash).toContain("view=histogram");
    expect(screen.queryByText("GRID")).toBeNull();
    // Other views keep the switch on a row of their own.
    expect(screen.getByRole("toolbar", { name: "보기 전환" }).closest(".view-switch-row")).toBeTruthy();
  });

  it("a node with only the column view (리뷰보드) shows no switch (visual-polish S2)", () => {
    routeTo("review");
    renderQ(
      <ViewSwitch>
        <GridStub />
      </ViewSwitch>,
    );
    expect(screen.getByText("GRID")).toBeTruthy();
    expect(screen.queryByRole("toolbar", { name: "보기 전환" })).toBeNull();
  });

  it("switches views with Alt+Shift+1–4 and drops an unavailable view= from the URL", () => {
    installFetch({ "/files": () => jsonResponse({ candidates: [], total: 0 }) });
    routeTo("files");
    renderQ(
      <ViewSwitch>
        <div>GRID</div>
      </ViewSwitch>,
    );
    const key = (digit: string, char: string) =>
      new KeyboardEvent("keydown", {
        key: char,
        code: `Digit${digit}`,
        altKey: true,
        shiftKey: true,
        cancelable: true,
        bubbles: true,
      });
    act(() => {
      dispatchShortcut(key("2", "@"));
    });
    expect(useAppStore.getState().route.view).toBe("thumbnails");
    act(() => {
      dispatchShortcut(key("3", "#")); // chat: not available on files → reason, no change
    });
    expect(useAppStore.getState().route.view).toBe("thumbnails");
    act(() => {
      dispatchShortcut(key("1", "!"));
    });
    expect(useAppStore.getState().route.view).toBeUndefined();

    act(() => useAppStore.getState().navigate({ runId: "run-1", collection: "files", view: "chat" }));
    expect(useAppStore.getState().route.view).toBeUndefined();
    expect(screen.getByText("GRID")).toBeTruthy();
  });
});

// --- thumbnails ---------------------------------------------------------------

describe("thumbnail loading", () => {
  it("createLimiter runs at most N tasks at once and drops aborted queued tasks", async () => {
    const limit = createLimiter(2);
    let running = 0;
    let peak = 0;
    const releases: Array<() => void> = [];
    const task = () =>
      new Promise<number>((resolve) => {
        running += 1;
        peak = Math.max(peak, running);
        releases.push(() => {
          running -= 1;
          resolve(running);
        });
      });
    const aborter = new AbortController();
    const started = [limit(undefined, task), limit(undefined, task), limit(undefined, task)];
    const dropped = limit(aborter.signal, task);
    aborter.abort();
    await expect(dropped).rejects.toBeDefined();
    expect(peak).toBe(2);
    releases.shift()?.();
    await started[0];
    await waitFor(() => expect(releases.length).toBe(2));
    for (const release of releases.splice(0)) release();
    await Promise.all(started);
    expect(peak).toBe(2);
  });

  it("loads the server thumbnail and falls back to the original only when it fails", async () => {
    const calls = installFetch({
      "/source-thumbnail": (url) =>
        /bad\.(png|svg)$/.test(url.searchParams.get("path") ?? "")
          ? jsonResponse({ detail: "unsupported" }, 415)
          : new Response("thumb", { status: 200 }),
      "/source-file": (url) =>
        url.searchParams.get("path")?.endsWith(".svg")
          ? new Response("<svg><script>alert(1)</script></svg>", {
              headers: { "content-type": "image/svg+xml" },
            })
          : new Response("original", { status: 200 }),
    });
    const ok = await loadThumbBlob("run-1", "C:/x/a.jpg", new AbortController().signal);
    expectBlob(ok);
    expect(await (ok as Blob).text()).toBe("thumb");
    expect(calls.map((c) => c.url.split("?")[0])).toEqual(["/api/runs/run-1/source-thumbnail"]);
    expect(new URL(calls[0]?.url ?? "", "http://x").searchParams.get("size")).toBe(String(THUMB_SIZE));

    const fallback = await loadThumbBlob("run-1", "C:/x/bad.png", new AbortController().signal);
    expectBlob(fallback);
    expect(await (fallback as Blob).text()).toBe("original");
    expect(calls.slice(1).map((c) => c.url.split("?")[0])).toEqual([
      "/api/runs/run-1/source-thumbnail",
      "/api/runs/run-1/source-file",
    ]);
    expect(THUMB_CONCURRENCY).toBe(6);

    // An SVG original never becomes a blob: URL (the console's origin): a data: URL instead.
    const svg = await loadThumbBlob("run-1", "C:/x/bad.svg", new AbortController().signal);
    expect(typeof svg).toBe("string");
    expect(String(svg)).toMatch(/^data:image\/svg\+xml;base64,/);
  });

  it("decodes at most POSTER_CONCURRENCY film posters at once; pictures do not wait behind them", async () => {
    let inFlight = 0;
    let peak = 0;
    const pending: Array<() => void> = [];
    installFetch({
      "/source-thumbnail": (url) => {
        if (url.searchParams.get("path")?.endsWith(".jpg")) return new Response("thumb", { status: 200 });
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        return new Promise<Response>((resolve) =>
          pending.push(() => {
            inFlight -= 1;
            resolve(new Response("poster", { status: 200 }));
          }),
        );
      },
    });
    const signal = new AbortController().signal;
    const films = ["a", "b", "c", "d", "e", "f"].map((name) =>
      loadPosterBlob("run-1", `C:/x/${name}.mp4`, signal),
    );
    await waitFor(() => expect(pending.length).toBe(POSTER_CONCURRENCY));
    // Six films queued, yet a picture still gets a thumbnail slot right away.
    expectBlob(await loadThumbBlob("run-1", "C:/x/p.jpg", signal));
    for (let released = 0; released < films.length; released += 1) {
      await waitFor(() => expect(pending.length).toBeGreaterThan(0));
      pending.shift()?.();
    }
    await Promise.all(films);
    expect(peak).toBe(POSTER_CONCURRENCY);
  });

  it("names 썸네일 꺼짐 from the server's 503 (no Pillow), shows the original, and clears once a thumbnail loads", async () => {
    const off = "썸네일 꺼짐(Pillow 없음): 서버에 pip install 'rapidtriage[web]'로 Pillow를 설치하세요.";
    let pillow = false;
    installFetch({
      "/source-thumbnail": () =>
        pillow ? new Response("thumb", { status: 200 }) : jsonResponse({ detail: off }, 503),
      "/source-file": () => new Response("original", { status: 200 }),
    });
    useThumbsOff.setState({ reason: null });
    const fallback = await loadThumbBlob("run-1", "C:/x/a.jpg", new AbortController().signal);
    expect(await (fallback as Blob).text()).toBe("original");
    expect(useThumbsOff.getState().reason).toBe(off);
    pillow = true;
    await loadThumbBlob("run-1", "C:/x/b.jpg", new AbortController().signal);
    expect(useThumbsOff.getState().reason).toBeNull();
  });
});

describe("thumbnail model", () => {
  it("keeps image rows only and sorts by name / date / size", () => {
    const rows = [
      row({ rowKey: "b", sourcePath: "C:/x/b.PNG", timestamp: "2026-01-02", fields: { size: 5 } }),
      row({ rowKey: "a", sourcePath: "C:/x/a.jpg", timestamp: "2026-01-03", fields: { size: 50 } }),
      row({ rowKey: "t", sourcePath: "C:/x/t.txt" }),
      row({ rowKey: "v", sourcePath: "C:/x/v.jpg", artifactType: "media-video" }),
      row({ rowKey: "c", sourcePath: "C:/x/c.gif", fields: { size: 20 } }),
    ];
    const images = rows.filter(isImageRow);
    expect(images.map((r) => r.rowKey)).toEqual(["b", "a", "c"]);
    expect(sortThumbs(images, "name-asc").map((r) => r.rowKey)).toEqual(["a", "b", "c"]);
    expect(sortThumbs(images, "date-desc").map((r) => r.rowKey)).toEqual(["a", "b", "c"]);
    expect(sortThumbs(images, "size-asc").map((r) => r.rowKey)).toEqual(["b", "c", "a"]);
  });

  it("films join the grid: isVideoRow by extension or kind, isTileRow is both", () => {
    const clip = row({ rowKey: "m", sourcePath: "C:/x/clip.mp4" });
    const kindClip = row({ rowKey: "k", sourcePath: "C:/x/no-extension", artifactType: "media-video" });
    const photo = row({ rowKey: "p", sourcePath: "C:/x/p.jpg" });
    const sound = row({ rowKey: "s", sourcePath: "C:/x/s.mp3" });
    const text = row({ rowKey: "t", sourcePath: "C:/x/notes.txt" });
    expect([clip, kindClip].every(isVideoRow)).toBe(true);
    expect([photo, sound, text].some(isVideoRow)).toBe(false);
    // A film is not a still image: the gallery draws both, the image-only passes stay unchanged.
    expect(isImageRow(clip)).toBe(false);
    expect([clip, kindClip, photo].every(isTileRow)).toBe(true);
    expect([sound, text].some(isTileRow)).toBe(false);
  });

  it("moves like an ARIA grid", () => {
    // 7 tiles, 3 per row: 0 1 2 / 3 4 5 / 6
    expect(gridMove(0, { key: "ArrowRight" }, 3, 7)).toBe(1);
    expect(gridMove(2, { key: "ArrowRight" }, 3, 7)).toBe(3);
    expect(gridMove(1, { key: "ArrowDown" }, 3, 7)).toBe(4);
    expect(gridMove(4, { key: "ArrowDown" }, 3, 7)).toBe(4); // no tile below
    expect(gridMove(4, { key: "ArrowUp" }, 3, 7)).toBe(1);
    expect(gridMove(4, { key: "Home" }, 3, 7)).toBe(3);
    expect(gridMove(4, { key: "End" }, 3, 7)).toBe(5);
    expect(gridMove(6, { key: "End" }, 3, 7)).toBe(6);
    expect(gridMove(4, { key: "Home", ctrlKey: true }, 3, 7)).toBe(0);
    expect(gridMove(0, { key: "End", ctrlKey: true }, 3, 7)).toBe(6);
    expect(gridMove(0, { key: "x" }, 3, 7)).toBeNull();
  });
});

describe("ThumbnailView", () => {
  const names = ["a.jpg", "b.png", "c.gif", "d.jpeg", "e.bmp", "f.webp", "g.tif", "notes.txt"];
  const pictures = {
    "/files": () =>
      jsonResponse({
        candidates: names.map((name) => ({ path: `C:/case/${name}`, name, extension: name.split(".")[1] })),
        total: names.length,
      }),
    "/source-thumbnail": () => new Response("thumb", { status: 200 }),
  };

  async function judgeTwoPictures() {
    installFetch({
      ...pictures,
      "/case-db/ensure": () => jsonResponse({ database: "D:/out/rapidtriage-case.db", case_id: "run-out" }),
      "/review-batch": () => jsonResponse({ ok: true }),
    });
    renderQ(<ThumbnailView />);
    const grid = await screen.findByRole("grid", { name: /이미지 7개/ });
    const cells = () => Array.from(grid.querySelectorAll<HTMLElement>('[role="gridcell"]'));
    await waitFor(() => expect(cells().length).toBe(7));
    act(() => cells()[0]?.focus());
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: " " });
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowRight" });
    await waitFor(() => expect(document.activeElement?.getAttribute("data-thumb-index")).toBe("1"));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: " " });
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(2);

    await act(() =>
      runVerdict(null, "relevant", {
        ctx: { runId: "run-1", selectedRowKeys: [...useGridLocalStore.getState().selectedKeys] },
      }),
    );
  }

  it("renders a keyboard-navigable grid and opens the viewer in image mode", async () => {
    installFetch({
      "/files": () =>
        jsonResponse({
          candidates: names.map((name, i) => ({
            path: `C:/case/${name}`,
            name,
            extension: name.split(".")[1],
            size: i,
          })),
          total: names.length,
        }),
    });
    renderQ(<ThumbnailView />);
    const grid = await screen.findByRole("grid", { name: /썸네일 격자, 이미지 7개/ });
    const cells = () => Array.from(grid.querySelectorAll<HTMLElement>('[role="gridcell"]'));
    await waitFor(() => expect(cells().length).toBe(7));
    expect(cells().filter((c) => c.tabIndex === 0)).toHaveLength(1);
    // 800 px / 152 px tiles = 5 per row.
    expect(grid.getAttribute("aria-colcount")).toBe("5");

    act(() => cells()[0]?.focus());
    expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/a.jpg");
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowRight" });
    await waitFor(() => expect(document.activeElement?.getAttribute("data-thumb-index")).toBe("1"));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowDown" });
    await waitFor(() => expect(document.activeElement?.getAttribute("data-thumb-index")).toBe("6"));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Home", ctrlKey: true });
    await waitFor(() => expect(document.activeElement?.getAttribute("data-thumb-index")).toBe("0"));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "End" });
    await waitFor(() => expect(document.activeElement?.getAttribute("data-thumb-index")).toBe("4"));

    const before = useGridLocalStore.getState().viewerFocusRequests;
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });
    const state = useGridLocalStore.getState();
    expect(state.target?.preferredMode).toBe("image");
    expect(state.target?.sourcePath).toBe("C:/case/e.bmp");
    expect(state.viewerFocusRequests).toBe(before + 1);

    fireEvent.keyDown(document.activeElement as HTMLElement, { key: " " });
    expect([...useGridLocalStore.getState().selectedKeys]).toEqual([state.focusedRow?.rowKey]);
    expect(await screen.findByText("1개 선택")).toBeTruthy();
  });

  it("fits the tiles to the pane width when the list arrives after the loading card", async () => {
    vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(1600);
    onTestFinished(() => void vi.restoreAllMocks());
    installFetch({
      "/files": () =>
        jsonResponse({
          candidates: names.map((name) => ({ path: `C:/case/${name}`, name, extension: name.split(".")[1] })),
          total: names.length,
        }),
    });
    renderQ(<ThumbnailView />);
    expect(screen.queryByRole("grid")).toBeNull();
    const grid = await screen.findByRole("grid", { name: /이미지 7개/ });
    await waitFor(() => expect(grid.getAttribute("aria-colcount")).toBe("10"));
  });

  it("also draws media-image artifacts and loads tiles from source-thumbnail", async () => {
    const calls = installFetch({
      "/files": () =>
        jsonResponse({ candidates: [{ path: "C:/a.txt", name: "a.txt", extension: "txt" }], total: 1 }),
      "/artifacts": (url) =>
        url.searchParams.getAll("kind").includes("media-image")
          ? jsonResponse({
              artifacts: {
                "media-image": {
                  total: 2,
                  artifacts: [
                    { artifact_type: "media-image", path: "C:/case/p1.jpg", details: {} },
                    { artifact_type: "media-image", path: "C:/case/p2.png", details: {} },
                  ],
                },
              },
            })
          : jsonResponse({ artifacts: {} }),
      "/source-thumbnail": () => new Response("thumb", { status: 200 }),
    });
    renderQ(<ThumbnailView />);
    expect(await screen.findByRole("grid", { name: /이미지 2개/ })).toBeTruthy();
    expect(await screen.findByText(/이미지 2건/)).toBeTruthy();
    await waitFor(() =>
      expect(calls.some((c) => c.url.includes("/api/runs/") && c.url.includes("/source-thumbnail?"))).toBe(
        true,
      ),
    );
    const thumb = calls.find((c) => c.url.includes("/source-thumbnail"));
    expect(new URL(thumb?.url ?? "", "http://x").searchParams.get("size")).toBe(String(THUMB_SIZE));
  });

  it("selects long, case-distinct references by their original row IDs", async () => {
    const prefix = `C:\\${"section\\".repeat(520)}`;
    const calls = installFetch({
      "/files": () =>
        jsonResponse({
          candidates: [{ path: `${prefix}📷Age.png`, name: "📷Age.png", record_index: 27 }],
          total: 1,
        }),
      "/artifacts": () =>
        jsonResponse({
          artifacts: {
            "media-image": {
              total: 1,
              artifacts: [
                {
                  artifact_type: "media-image",
                  record_index: 51,
                  details: { source_path: `${prefix}📷age.png` },
                },
              ],
            },
          },
        }),
      "/media/similar": () => jsonResponse({ detail: "이미지 없음" }, 404),
    });
    renderQ(<ThumbnailView />);
    const file = await screen.findByRole("gridcell", { name: /📷Age\.png/ });
    act(() => file.focus());
    fireEvent.click(screen.getByTestId("media-panel-similar"));
    const requests = () =>
      calls
        .filter((call) => call.url.includes("/media/similar?"))
        .map((call) => new URL(call.url, "http://x").searchParams);
    await waitFor(() => expect(requests().at(-1)?.get("ref_id")).toBe("/candidates/27"));
    const media = screen.getByRole("gridcell", { name: /📷age\.png/ });
    act(() => media.focus());
    await waitFor(() => expect(requests().at(-1)?.get("ref_id")).toBe("/media-image/51"));
    expect(requests().every((params) => !params.has("ref") && params.toString().length < 100)).toBe(true);
  });

  it("사진 크기: a bigger tile asks the server for a bigger thumbnail and fits fewer per row", async () => {
    const calls = installFetch({
      ...pictures,
    });
    renderQ(<ThumbnailView />);
    const grid = await screen.findByRole("grid", { name: /이미지 7개/ });
    // 800 px / 152 px = 5 per row at 보통.
    expect(grid.getAttribute("aria-colcount")).toBe("5");
    await waitFor(() => expect(calls.some((c) => c.url.includes("/source-thumbnail"))).toBe(true));
    const sizeOf = (c: { url: string }) => new URL(c.url, "http://x").searchParams.get("size");
    expect(calls.filter((c) => c.url.includes("/source-thumbnail")).map(sizeOf)).toContain(
      String(THUMB_SIZES.보통.request),
    );

    const before = calls.length;
    fireEvent.change(screen.getByTestId("thumb-size"), { target: { value: "아주 크게" } });
    // 800 px / 376 px = 2 per row, and the server renders the bigger edge.
    await waitFor(() => expect(grid.getAttribute("aria-colcount")).toBe("2"));
    await waitFor(() =>
      expect(
        calls
          .slice(before)
          .filter((c) => c.url.includes("/source-thumbnail"))
          .map(sizeOf),
      ).toContain(String(THUMB_SIZES["아주 크게"].request)),
    );
    // The choice survives a reload.
    expect(useViewPrefs.getState().thumbSize).toBe("아주 크게");
  });

  it("J / K from the viewer walk the gallery: the next key is the next picture", async () => {
    installFetch({
      ...pictures,
    });
    renderQ(<ThumbnailView />);
    const grid = await screen.findByRole("grid", { name: /이미지 7개/ });
    const cells = () => Array.from(grid.querySelectorAll<HTMLElement>('[role="gridcell"]'));
    await waitFor(() => expect(cells().length).toBe(7));
    act(() => cells()[0]?.focus());
    expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/a.jpg");
    // The gallery registers itself as the row source, so 다음 행 / 이전 행 work from the viewer.
    const stepCommands = verdictFlowCommands(null);
    const next = stepCommands.find((c) => c.id === "navigate.row.next");
    const prev = stepCommands.find((c) => c.id === "navigate.row.prev");
    expect(next?.disabledReason?.(VIEW_CTX)).toBeUndefined();
    act(() => void next?.run?.(VIEW_CTX));
    await waitFor(() => expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/b.png"));
    act(() => void prev?.run?.(VIEW_CTX));
    await waitFor(() => expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/a.jpg"));
  });

  it("a verdict on a selection clears it, so the next key judges the picture on screen", async () => {
    useVerdictPrefs.getState().setAdvance("next");
    await judgeTwoPictures();
    // The cursor moved past the batch, and the batch is no longer selected: the next R / X acts on
    // c.gif, not again on a.jpg + b.png.
    await waitFor(() => expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/c.gif"));
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(0);
  });

  it("with 그대로 a judged selection holds until the cursor moves, then a key judges the picture on screen", async () => {
    useVerdictPrefs.getState().setAdvance("stay");
    await judgeTwoPictures();
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(2);
    expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/b.png");

    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowRight" });
    await waitFor(() => expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/c.gif"));
    await waitFor(() => expect(useGridLocalStore.getState().selectedKeys.size).toBe(0));
  });

  it("at the loaded end with rows still unscanned, a step says 'unloaded', not 'none left'", async () => {
    // A full page of pictures fills the viewport, so the automatic scan stops with rows left.
    installFetch({
      "/files": (url) => {
        const offset = Number(url.searchParams.get("offset") ?? 0);
        const limit = Number(url.searchParams.get("limit") ?? 0);
        return jsonResponse({
          candidates: Array.from({ length: Math.min(limit, 1000 - offset) }, (_, i) => ({
            path: `C:/case/p${String(offset + i).padStart(4, "0")}.jpg`,
            name: `p${String(offset + i).padStart(4, "0")}.jpg`,
            extension: "jpg",
          })),
          total: 1000,
        });
      },
      "/source-thumbnail": () => new Response("thumb", { status: 200 }),
    });
    renderQ(<ThumbnailView />);
    const grid = await screen.findByRole("grid", { name: `썸네일 격자, 이미지 ${PAGE_SIZE}개` });
    const first = await waitFor(() => {
      const cell = grid.querySelector<HTMLElement>('[data-thumb-index="0"]');
      expect(cell).not.toBeNull();
      return cell as HTMLElement;
    });
    act(() => first.focus());
    fireEvent.keyDown(first, { key: "End", ctrlKey: true });
    const source = currentRowSource();
    const lastPath = `C:/case/p${String(PAGE_SIZE - 1).padStart(4, "0")}.jpg`;
    await waitFor(() => expect(source?.getFocusedRow?.()?.sourcePath).toBe(lastPath));
    expect(source?.moveFocus?.({ step: 1, domFocus: false })).toBe("unloaded");
    expect(source?.moveFocus?.({ unreviewed: true, domFocus: false })).toBe("unloaded");
  });

  it("더 불러오기 fetches at once, without waiting for a scroll to the end", async () => {
    // The automatic scan reaches its ceiling; its last page is pictures enough to fill the screen.
    const lastAuto = THUMB_AUTOLOAD_ROWS - PAGE_SIZE;
    const calls = installFetch({
      "/files": (url) => {
        const offset = Number(url.searchParams.get("offset") ?? 0);
        const limit = Number(url.searchParams.get("limit") ?? 0);
        const ext = offset >= lastAuto ? "jpg" : "txt";
        return jsonResponse({
          candidates: Array.from({ length: limit }, (_, i) => ({
            path: `C:/case/f${offset + i}.${ext}`,
            name: `f${offset + i}.${ext}`,
            extension: ext,
          })),
          total: THUMB_AUTOLOAD_ROWS * 2,
        });
      },
      "/source-thumbnail": () => new Response("thumb", { status: 200 }),
    });
    renderQ(<ThumbnailView />);
    const more = await screen.findByRole("button", { name: "더 불러오기" }, { timeout: 20_000 });
    const offsets = () =>
      calls
        .filter((c) => c.url.includes("/files"))
        .map((c) => Number(new URL(c.url, "http://x").searchParams.get("offset")));
    // The scan stopped at its ceiling (the page past it is prefetched).
    const scannedTo = Math.max(...offsets());
    expect(scannedTo).toBeGreaterThanOrEqual(lastAuto);
    fireEvent.click(more);
    await waitFor(() => expect(Math.max(...offsets())).toBeGreaterThan(scannedTo));
  }, 30_000);

  it("a film the server cannot poster stays a placeholder that says why, never the whole original", async () => {
    const calls = installFetch({
      "/files": () =>
        jsonResponse({
          candidates: [
            { path: "C:/case/dashcam1.mp4", name: "dashcam1.mp4", extension: "mp4", size: 2_000_000_000 },
            { path: "C:/case/dashcam2.mov", name: "dashcam2.mov", extension: "mov", size: 2_000_000_000 },
            { path: "C:/case/p.jpg", name: "p.jpg", extension: "jpg" },
          ],
          total: 3,
        }),
      // The server's own answer without the optional [dashcam] extra.
      "/source-thumbnail": (url) =>
        url.searchParams.get("path")?.endsWith(".jpg")
          ? jsonResponse({ detail: "unsupported" }, 415)
          : jsonResponse(
              { detail: "video poster frames require OpenCV (pip install 'rapidtriage[dashcam]')" },
              503,
            ),
      "/source-file": () => new Response("original", { status: 200 }),
    });
    renderQ(<ThumbnailView />);
    await screen.findByRole("grid", { name: /이미지 3개/ });
    await waitFor(() => expect(screen.getAllByText("영상 미리 보기 없음")).toHaveLength(2));
    expect(screen.getAllByText("서버에 OpenCV 없음")).toHaveLength(2);
    const originals = calls
      .filter((c) => c.url.includes("/source-file"))
      .map((c) => new URL(c.url, "http://x").searchParams.get("path"));
    // The photograph may still fall back to its original; a film never does.
    expect(originals).toEqual(["C:/case/p.jpg"]);
  });

  it("a picture whose original will not decode says 미리 보기 없음 instead of an empty tile", async () => {
    installFetch({
      "/files": () =>
        jsonResponse({
          candidates: [{ path: "C:/case/log.png", name: "log.png", extension: "png" }],
          total: 1,
        }),
      "/source-thumbnail": () =>
        jsonResponse({ detail: "source file could not be decoded as an image" }, 415),
      "/source-file": () => new Response("[Tick:1] plain text", { status: 200 }),
    });
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => "blob:original");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    const { container } = renderQ(<ThumbnailView />);
    await screen.findByRole("grid", { name: /이미지 1개/ });
    const img = await waitFor(() => {
      const found = container.querySelector("img.thumb-img");
      expect(found).toBeTruthy();
      return found as HTMLImageElement;
    });
    fireEvent.error(img);
    expect(await screen.findByText("미리 보기 없음")).toBeTruthy();
    expect(container.querySelector("img.thumb-img")).toBeNull();
  });

  it("says 불러오는 중 only while a page is on its way, not while more rows wait for a scroll", async () => {
    installFetch({
      "/files": (url) => {
        const offset = Number(url.searchParams.get("offset") ?? 0);
        const limit = Number(url.searchParams.get("limit") ?? 0);
        return jsonResponse({
          candidates: Array.from({ length: limit }, (_, i) => ({
            path: `C:/case/p${offset + i}.jpg`,
            name: `p${offset + i}.jpg`,
            extension: "jpg",
          })),
          total: PAGE_SIZE * 4,
        });
      },
      "/source-thumbnail": () => new Response("thumb", { status: 200 }),
    });
    renderQ(<ThumbnailView />);
    const count = await screen.findByText(new RegExp(`이미지 ${PAGE_SIZE}건`));
    await waitFor(() => expect(count.textContent).not.toContain("불러오는 중"));
    expect(count.getAttribute("title")).toBe(`${PAGE_SIZE.toLocaleString("ko-KR")}행 검사`);
  });

  it("explains an empty node", async () => {
    installFetch({
      "/files": () => jsonResponse({ candidates: [{ path: "C:/a.txt", name: "a.txt" }], total: 1 }),
    });
    renderQ(<ThumbnailView />);
    expect(await screen.findByText("이 노드에는 썸네일로 표시할 이미지가 없습니다.")).toBeTruthy();
  });

  it("a tile marked only by a 북마크 tag shows the bookmark glyph and names it (review #99 P3)", async () => {
    installFetch({
      "/files": () =>
        jsonResponse({
          candidates: ["a.jpg", "b.png"].map((name) => ({
            path: `C:/case/${name}`,
            name,
            extension: name.split(".")[1],
          })),
          total: 2,
        }),
      "/review-map": () =>
        jsonResponse({
          marks: [
            {
              citation_id: "c1",
              target_type: "file",
              target_id: "1",
              status: "unreviewed",
              tags: ["북마크"],
              note: "",
              include_in_report: false,
              updated_at: "",
              collection: "files",
              kind: "",
              locator: "/candidates/1",
            },
          ],
        }),
    });
    renderQ(<ThumbnailView />);
    const tile = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('[data-thumb-index] svg[data-verdict="bookmark"]');
      if (!el) throw new Error("no bookmark glyph yet");
      return el.closest<HTMLElement>("[data-thumb-index]") as HTMLElement;
    });
    expect(tile.getAttribute("aria-label")).toContain("b.png");
    expect(tile.getAttribute("aria-label")).toContain("북마크");
    expect(document.querySelectorAll(".thumb-caption .verdict-shape")).toHaveLength(1);
  });

  it("미디어 탐색기: 유사 사진 찾기 narrows the grid, selects the set, and keeps the blur", async () => {
    installFetch({
      "/files": () =>
        jsonResponse({
          candidates: ["a.jpg", "b.png", "c.gif"].map((name) => ({ path: `C:/case/${name}`, name })),
          total: 3,
        }),
      "/media/similar": () =>
        jsonResponse({
          run_id: "run-1",
          ref: { path: "C:/case/a.jpg", record_index: 0, perceptual_hash: "0", sha256: null },
          max_distance: 8,
          limit: 100,
          items: [
            {
              path: "C:\\case\\b.png",
              name: "b.png",
              kind: "media-image",
              record_index: 1,
              locator: "/artifacts/1",
              distance: 3,
              same_hash: false,
              sha256: null,
              camera: null,
              captured_at: null,
            },
          ],
          counts: { indexed: 3, with_phash: 3, same_hash: 0, near: 1, matched: 1, returned: 1 },
        }),
    });
    useViewPrefs.setState({ mediaBlur: true });
    renderQ(<ThumbnailView />);
    const grid = await screen.findByRole("grid", { name: /이미지 3개/ });
    const cells = () => Array.from(grid.querySelectorAll<HTMLElement>('[role="gridcell"]'));
    await waitFor(() => expect(cells().length).toBe(3));
    // The panel works on the active tile (the roving tab stop, a.jpg until focus moves).
    act(() => cells()[0]?.focus());
    fireEvent.click(screen.getByTestId("media-panel-similar"));
    expect(screen.getByTestId("media-panel-similar").getAttribute("aria-pressed")).toBe("true");
    const panel = await screen.findByTestId("media-panel");
    expect(panel.textContent).toContain("유사 사진 찾기: a.jpg");
    await waitFor(() => expect(panel.textContent).toContain("pHash 거리 3"));
    fireEvent.click(screen.getByRole("button", { name: "격자에 이 묶음만" }));
    expect(await screen.findByRole("grid", { name: /이미지 2개/ })).toBeTruthy();
    expect(screen.getByTestId("media-narrow").textContent).toContain("2건 표시");
    expect(document.querySelector(".thumb-view")?.hasAttribute("data-media-blur")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "이 묶음 선택(태그용)" }));
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(2);
    expect(await screen.findByText("2개 선택")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "모두 보기" }));
    expect(await screen.findByRole("grid", { name: /이미지 3개/ })).toBeTruthy();
    useViewPrefs.setState({ mediaBlur: false });
  });
});

// --- chat -------------------------------------------------------------------

function messageRow(i: number, details: Record<string, unknown>, type = "mobile-message") {
  return {
    provider: "mobile-export-artifacts",
    artifact_type: type,
    path: "C:/export/chat.json",
    details: { source_index: i, ...details },
  };
}

const CHAT_ROWS = [
  messageRow(0, {
    conversation_id: "room-a",
    sender: "김",
    timestamp: "2026-10-01T01:00:00Z",
    message_text: "내일 회의 10시",
  }),
  messageRow(1, {
    conversation_id: "room-b",
    sender: "박",
    timestamp: "2026-10-03T09:00:00Z",
    message_text: "자료 보냄",
    attachment_name: "회의록.pdf",
  }),
  messageRow(2, {
    conversation_id: "room-a",
    sender: "이",
    timestamp: "2026-10-01T00:30:00Z",
    raw: { message: "안녕하세요" },
  }),
  messageRow(3, {
    conversation_id: "room-b",
    sender: "최",
    timestamp: "2026-10-02T09:00:00Z",
    message_text: "확인",
  }),
  messageRow(4, { app: "KakaoTalk" }, "mobile-app"),
];

describe("chat model", () => {
  it("keeps submillisecond order and breaks ties by input order", () => {
    const times = [
      "2024-05-01T01:02:03.000002Z",
      "2024-05-01T10:02:03.000001+09:00",
      "2024-05-01T01:02:03.000001Z",
    ];
    const rows = times.map((timestamp) =>
      row({
        rowKey: timestamp,
        artifactType: "chat-message",
        fields: { details: { conversation_title: "주간", timestamp } },
      }),
    );
    const [room] = groupConversations(rows);
    expect(room?.messages.map((m) => m.timestamp)).toEqual([times[1], times[2], times[0]]);
    expect(room?.lastTimestamp).toBe(times[0]);
  });

  it("names the profile when the room and account labels coincide", () => {
    const rows = ["가", "나"].map((user) =>
      row({
        rowKey: user,
        artifactType: "chat-message",
        fields: {
          details: { conversation_title: "주간", app_id: "app", service: "업무", account_owner: "주", user },
        },
      }),
    );
    expect(groupConversations(rows).map((c) => c.label)).toEqual([
      "주간: 업무 · 주 · 가",
      "주간: 업무 · 주 · 나",
    ]);
  });

  it("adds no profile that both rooms share", () => {
    const rows = ["1", "2"].map((name) =>
      row({
        rowKey: name,
        artifactType: "kakaotalk-message",
        fields: {
          details: {
            conversation_title: "주간",
            user: "가",
            source_path: `C:/Users/가/AppData/Local/Kakao/${name}.edb`,
          },
        },
      }),
    );
    expect(groupConversations(rows).map((c) => c.label)).toEqual(["주간: 가", "주간: 가"]);
  });

  it("groups message rows into time-ordered conversations, newest conversation first", () => {
    const rows = CHAT_ROWS.map((raw, i) =>
      row({
        rowKey: `m${i}`,
        artifactType: raw.artifact_type,
        sourcePath: raw.path,
        fields: { details: raw.details, kind: "mobile-export" },
      }),
    );
    expect(rows.filter(isMessageRow)).toHaveLength(4);
    const conversations = groupConversations(rows);
    expect(conversations.map((c) => c.id)).toEqual(["room-b", "room-a"]);
    expect(conversations[1]?.messages.map((m) => m.text)).toEqual(["안녕하세요", "내일 회의 10시"]);
    expect(conversations[0]?.messages[1]?.attachments).toEqual(["회의록.pdf"]);
    expect(conversations[0]?.participants).toEqual(["최", "박"]);
  });

  it("an untimed message between timed ones never breaks the time order", () => {
    const rows = [
      messageRow(0, { conversation_id: "room", timestamp: "2026-10-01T10:05:00Z", message_text: "late" }),
      messageRow(1, { conversation_id: "room", message_text: "untimed" }),
      messageRow(2, { conversation_id: "room", timestamp: "2026-10-01T10:01:00Z", message_text: "early" }),
    ].map((raw, i) =>
      row({ rowKey: `u${i}`, artifactType: raw.artifact_type, fields: { details: raw.details } }),
    );
    expect(groupConversations(rows)[0]?.messages.map((m) => m.text)).toEqual(["early", "late", "untimed"]);
  });

  it("keeps the same KakaoTalk room of two accounts apart", () => {
    const message = (user: string, id: number, direction: string) =>
      row({
        rowKey: `${user}-${id}`,
        artifactType: "kakaotalk-message",
        fields: {
          details: {
            conversation_id: "42",
            sender: "12345",
            direction,
            message_text: `m${id}`,
            timestamp: `2024-03-09T16:00:0${id}Z`,
            source_path: `C:\\Users\\${user}\\AppData\\Local\\Kakao\\KakaoTalk\\users\\x\\chatLogs_42.edb`,
          },
        },
      });
    const conversations = groupConversations([
      message("alice", 1, "발신"),
      message("alice", 2, "발신"),
      message("bob", 1, "수신"),
    ]);
    expect(conversations.map((c) => [c.label, c.messages.map((m) => [m.text, m.outgoing])])).toEqual([
      [
        "42: alice",
        [
          ["m1", true],
          ["m2", true],
        ],
      ],
      ["42: bob", [["m1", false]]],
    ]);
  });

  it("keeps the same conversation number of two messenger accounts or services apart", () => {
    const message = (id: number, details: Record<string, unknown>) =>
      row({
        rowKey: `d${id}`,
        artifactType: "chat-message",
        fields: {
          details: {
            user: "Lab",
            app_id: "skype",
            service: "Skype",
            source_format: "sqlite",
            store_path: "C:/Users/Lab/AppData/Roaming/Skype/a/main.db",
            conversation_id: "5",
            message_text: `m${id}`,
            timestamp: `2024-01-15T01:0${id}:00Z`,
            ...details,
          },
        },
      });
    const shown = (...rows: ReturnType<typeof message>[]) =>
      groupConversations(rows).map((c) => [c.label, c.messages.map((m) => m.text)]);
    expect(
      shown(
        message(1, { account_owner: "lab.a", conversation_title: "업무" }),
        message(2, { account_owner: "lab.b", conversation_title: "가족" }),
        message(3, { account_owner: "lab.a", conversation_title: "업무", store_path: "C:/copy/main.db" }),
      ),
    ).toEqual([
      ["업무", ["m1", "m3"]],
      ["가족", ["m2"]],
    ]);
    // WHY: no account recorded: the evidence database tells them apart, and a repeated label says which one.
    expect(shown(message(1, {}), message(2, { store_path: "C:/b/main.db" })).map(([label]) => label)).toEqual(
      ["5: Skype · C:/b/main.db", "5: Skype · C:/Users/Lab/AppData/Roaming/Skype/a/main.db"],
    );
    expect(
      shown(message(1, { account_owner: "x" }), message(2, { account_owner: "x", app_id: "viber" })),
    ).toHaveLength(2);
    // WHY: ids of the service itself: its LevelDB and cache artifacts hold one conversation.
    const slack = { app_id: "slack", service: "Slack", conversation_id: "C1" };
    expect(
      shown(
        message(1, { ...slack, source_format: "leveldb-log", store_path: "C:/slack/leveldb" }),
        message(2, { ...slack, source_format: "chromium-cache", store_path: "C:/slack/cache" }),
      ),
    ).toEqual([["C1", ["m1", "m2"]]]);
  });

  it("highlights every query term case-insensitively", () => {
    expect(highlightTerms('회의 "PDF",x')).toEqual(["회의", "PDF", "x"]);
    expect(highlightParts("회의록.pdf 회의", ["회의", "pdf"])).toEqual([
      { text: "회의", hit: true },
      { text: "록.", hit: false },
      { text: "pdf", hit: true },
      { text: " ", hit: false },
      { text: "회의", hit: true },
    ]);
    expect(highlightParts("a+b", ["+"])).toEqual([
      { text: "a", hit: false },
      { text: "+", hit: true },
      { text: "b", hit: false },
    ]);
  });
});

describe("ChatView", () => {
  it("the arrows go on from the message that Alt+← opened, not from the one chosen last", async () => {
    installFetch({
      "/artifacts": () =>
        jsonResponse({ artifacts: { "mobile-export": { artifacts: CHAT_ROWS, total: CHAT_ROWS.length } } }),
    });
    useGridLocalStore.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts", kind: "mobile-export" }, q: "" },
    }));
    act(() =>
      useAppStore.getState().navigate({ runId: "run-1", collection: "artifacts", kind: "mobile-export" }),
    );
    renderQ(<ChatView />);
    await waitFor(() => expect(document.querySelectorAll("[data-chat-index]").length).toBe(2));
    const bubble = (i: number) => document.querySelector(`[data-chat-index="${i}"]`) as HTMLElement;
    act(() => bubble(1).focus());
    act(() =>
      useAppStore.getState().setViewerTarget({
        ref: { collection: "artifacts", kind: "mobile-export", locator: "/artifacts/3" },
        runId: "run-1",
        sourcePath: null,
      }),
    );
    const opened = document.querySelector('[data-chat-index][aria-current="true"]') as HTMLElement;
    expect(opened).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(opened));
  });

  it("a message the open conversation does not list is no verdict target until one is chosen", async () => {
    installFetch({
      "/artifacts": () =>
        jsonResponse({ artifacts: { "mobile-export": { artifacts: CHAT_ROWS, total: CHAT_ROWS.length } } }),
    });
    const grid = useGridLocalStore;
    grid.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts", kind: "mobile-export" }, q: "" },
    }));
    act(() =>
      useAppStore.getState().navigate({ runId: "run-1", collection: "artifacts", kind: "mobile-export" }),
    );
    const hidden = { collection: "artifacts", kind: "mobile-export", locator: "/artifacts/0" } as const;
    act(() => useAppStore.getState().setViewerTarget({ ref: hidden, runId: "run-1", sourcePath: null }));
    renderQ(<ChatView />);
    await waitFor(() => expect(document.querySelectorAll("[data-chat-index]").length).toBe(2));
    expect(reviewScope()).toMatchObject({ kind: "none", label: CHOOSE_ROW_REASON });
    const bubble = document.querySelector('[data-chat-index="0"]') as HTMLElement;
    act(() =>
      useAppStore.getState().setViewerTarget({
        ref: { ...hidden, locator: "/artifacts/3" },
        runId: "run-1",
        sourcePath: null,
      }),
    );
    fireEvent.click(bubble);
    expect(reviewScope()).toMatchObject({ kind: "row" });
  });

  it("the same message chosen again after Alt+← is published again", async () => {
    installFetch({
      "/artifacts": () =>
        jsonResponse({ artifacts: { "mobile-export": { artifacts: CHAT_ROWS, total: CHAT_ROWS.length } } }),
    });
    const grid = useGridLocalStore;
    grid.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts", kind: "mobile-export" }, q: "" },
    }));
    renderQ(<ChatView />);
    await waitFor(() => expect(document.querySelectorAll("[data-chat-index]").length).toBe(2));
    const bubble = document.querySelector('[data-chat-index="0"]') as HTMLElement;
    fireEvent.click(bubble);
    const chosen = grid.getState().target;
    expect(chosen).not.toBeNull();
    const before = { collection: "artifacts", kind: "mobile-export", locator: "/artifacts/99" } as const;
    const open = document.querySelector(".chat-thread");
    expect(fireEvent.keyDown(bubble, { key: "ArrowLeft", altKey: true })).toBe(true);
    expect(document.querySelector(".chat-thread")).toBe(open);
    act(() => useAppStore.getState().setViewerTarget({ ref: before, runId: "run-1", sourcePath: null }));
    fireEvent.click(bubble);
    expect(grid.getState().target).not.toBe(chosen);
    expect(grid.getState().target?.ref).toEqual(chosen?.ref);
  });

  it("lists conversations, highlights the route keyword and opens a bubble in the viewer", async () => {
    useGridLocalStore.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts", kind: "mobile-export" }, q: "회의" },
    }));
    installFetch({
      "/artifacts": () =>
        jsonResponse({ artifacts: { "mobile-export": { artifacts: CHAT_ROWS, total: CHAT_ROWS.length } } }),
    });
    renderQ(<ChatView />);
    const list = await screen.findByRole("listbox", { name: /대화 목록, 2개/ });
    const options = list.querySelectorAll('[role="option"]');
    expect(options[0]?.getAttribute("aria-selected")).toBe("true");
    expect(options[0]?.textContent).toContain("room-b");

    // Newest conversation (room-b): the attachment name carries the keyword.
    await waitFor(() => expect(document.querySelectorAll("mark.chat-hit")).toHaveLength(1));
    expect(screen.getByText(/검색어 일치 1건/)).toBeTruthy();

    // Switch to room-a with the keyboard and enter the bubbles with →.
    fireEvent.keyDown(options[0] as HTMLElement, { key: "ArrowDown" });
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });
    await waitFor(() => expect(document.activeElement?.getAttribute("data-chat-index")).toBe("0"));
    expect(document.activeElement?.getAttribute("aria-label")).toContain("안녕하세요");
    expect(document.querySelector("mark.chat-hit")?.textContent).toBe("회의");

    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowDown" });
    await waitFor(() => expect(document.activeElement?.getAttribute("data-chat-index")).toBe("1"));
    const before = useGridLocalStore.getState().viewerFocusRequests;
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });
    const state = useGridLocalStore.getState();
    expect(state.target?.ref.locator).toBe("/artifacts/0");
    expect(state.viewerFocusRequests).toBe(before + 1);

    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowLeft" });
    expect(document.activeElement?.getAttribute("role")).toBe("option");
  });

  it("a bubble marked only by a 북마크 tag shows the bookmark glyph and names it (review #99 P3)", async () => {
    useGridLocalStore.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts", kind: "mobile-export" }, q: "" },
    }));
    installFetch({
      "/artifacts": () =>
        jsonResponse({ artifacts: { "mobile-export": { artifacts: CHAT_ROWS, total: CHAT_ROWS.length } } }),
      "/review-map": () =>
        jsonResponse({
          marks: [
            {
              citation_id: "c1",
              target_type: "artifact",
              target_id: "1",
              status: "unreviewed",
              tags: ["북마크"],
              note: "",
              include_in_report: false,
              updated_at: "",
              collection: "artifacts",
              kind: "mobile-export",
              locator: "/artifacts/1",
            },
          ],
        }),
    });
    renderQ(<ChatView />);
    // room-b (the newest conversation, shown first) holds message 1.
    const glyph = await waitFor(() => {
      const el = document.querySelector('.chat-verdict svg[data-verdict="bookmark"]');
      if (!el) throw new Error("no bookmark glyph yet");
      return el;
    });
    expect(glyph.closest("[data-chat-index]")?.getAttribute("aria-label")).toContain("북마크");
  });

  it("reads Teams / Slack desktop messenger rows as conversations (r2 M1)", async () => {
    const teamsSlack = [
      {
        provider: "windows-messenger",
        artifact_type: "chat-message",
        path: "C:/Users/a/AppData/Roaming/Slack/IndexedDB/x.ldb",
        details: {
          service: "Slack",
          conversation_title: "#영업",
          sender: "kim",
          direction: "outgoing",
          message_text_preview: "견적서 보냅니다",
          timestamp: "2026-10-01T01:00:00Z",
        },
      },
      {
        provider: "windows-messenger",
        artifact_type: "chat-message",
        path: "C:/Users/a/AppData/Roaming/Slack/IndexedDB/x.ldb",
        details: {
          service: "Slack",
          conversation_title: "#영업",
          sender: "lee",
          direction: "incoming",
          message_text_preview: "받았습니다",
          timestamp: "2026-10-01T01:05:00Z",
        },
      },
      {
        provider: "windows-messenger",
        artifact_type: "chat-message",
        path: "C:/Users/a/AppData/Local/Packages/MSTeams/EBWebView/x.ldb",
        details: {
          service: "Microsoft Teams (new)",
          conversation_title: "프로젝트 A",
          sender: "park",
          direction: "unknown",
          message_text_preview: "회의 링크",
          timestamp: "2026-10-02T01:00:00Z",
        },
      },
      {
        provider: "windows-messenger",
        artifact_type: "chat-app-inventory",
        path: "C:/Users/a/AppData/Roaming/WeChat",
        details: { service: "WeChat" },
      },
    ];
    const rows = teamsSlack.map((raw, i) =>
      row({
        rowKey: `w${i}`,
        artifactType: raw.artifact_type,
        sourcePath: raw.path,
        fields: { details: raw.details, kind: "windows-messenger" },
      }),
    );
    expect(viewDisabledReason("chat", { id: "artifacts", kind: "windows-messenger" })).toBeUndefined();
    const conversations = groupConversations(rows);
    expect(conversations.map((c) => [c.label, c.service, c.messages.length])).toEqual([
      ["프로젝트 A", "Microsoft Teams (new)", 1],
      ["#영업", "Slack", 2],
    ]);
    expect(conversations[1]?.messages.map((m) => [m.sender, m.outgoing])).toEqual([
      ["kim", true],
      ["lee", false],
    ]);
    useGridLocalStore.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts", kind: "windows-messenger" } },
    }));
    installFetch({
      "/artifacts": () =>
        jsonResponse({
          artifacts: { "windows-messenger": { artifacts: teamsSlack, total: teamsSlack.length } },
        }),
    });
    renderQ(<ChatView />);
    expect(await screen.findByRole("listbox", { name: /대화 목록, 2개/ })).toBeTruthy();
  });

  it("marks KakaoTalk numeric chat / author ids as unresolved names (m11)", async () => {
    const kakao = [
      {
        provider: "kakaotalk-windows-correlation",
        artifact_type: "kakaotalk-message",
        path: "C:/Users/a/AppData/Local/Kakao/KakaoTalk/users/x/chatLogs_1.edb",
        details: {
          service: "KakaoTalk PC",
          conversation_id: "18291234567",
          sender: "4412345678",
          direction: "수신",
          message_text: "안녕",
          timestamp: "2026-10-01T01:00:00Z",
        },
      },
    ];
    const rows = kakao.map((raw, i) =>
      row({ rowKey: `k${i}`, artifactType: raw.artifact_type, fields: { details: raw.details } }),
    );
    expect(groupConversations(rows)[0]?.label).toBe("18291234567 (이름 미해석)");
    useGridLocalStore.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts", kind: "kakaotalk-windows" } },
    }));
    installFetch({
      "/artifacts": () =>
        jsonResponse({ artifacts: { "kakaotalk-windows": { artifacts: kakao, total: 1 } } }),
    });
    renderQ(<ChatView />);
    const sender = await screen.findByText(/4412345678 \(이름 미해석\)/);
    expect(sender.getAttribute("title")).toContain("이름을 찾지 못했습니다");
  });

  it("explains a messenger node without message rows", async () => {
    useGridLocalStore.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts", kind: "kakaotalk-windows" } },
    }));
    installFetch({
      "/artifacts": () =>
        jsonResponse({
          artifacts: {
            "kakaotalk-windows": {
              artifacts: [{ artifact_type: "kakaotalk-windows-source-candidate", path: "C:/x", details: {} }],
              total: 1,
            },
          },
        }),
    });
    renderQ(<ChatView />);
    expect(await screen.findByText("이 노드에는 대화 메시지가 없습니다.")).toBeTruthy();
  });
});

// --- histogram -----------------------------------------------------------------

function payload(buckets: Array<[string, number]>, bucketSeconds: number): TimelineHistogramPayload {
  return {
    total_events: buckets.reduce((s, [, c]) => s + c, 0),
    parsed_events: buckets.reduce((s, [, c]) => s + c, 0),
    unparsed_events: 0,
    bucket_seconds: bucketSeconds,
    bucket_count: buckets.length,
    range_start: buckets[0]?.[0] ?? null,
    range_end: null,
    sources: [],
    buckets: buckets.map(([start, count], index) => ({
      index,
      start,
      end: new Date(Date.parse(start) + bucketSeconds * 1000).toISOString(),
      count,
    })),
  };
}

describe("histogram model", () => {
  it("re-buckets 5-minute server buckets into hour bars with gaps filled", () => {
    const p = payload(
      [
        ["2026-10-01T10:00:00Z", 2],
        ["2026-10-01T10:05:00Z", 3],
        ["2026-10-01T11:10:00Z", 0],
        ["2026-10-01T12:55:00Z", 4],
        ["2026-10-01T13:00:00Z", 0],
      ],
      300,
    );
    const { granularity, buckets } = rebucket(p);
    expect(granularity).toBe("hour");
    expect(buckets.map((b) => b.count)).toEqual([5, 0, 4]);
    expect(new Date(buckets[2]?.startMs ?? 0).toISOString()).toBe("2026-10-01T12:00:00.000Z");
  });

  it("uses day bars for spans over three days and the server buckets for very long spans", () => {
    const days = payload(
      [
        ["2026-10-01T00:00:00Z", 1],
        ["2026-10-01T06:00:00Z", 1],
        ["2026-10-05T18:00:00Z", 2],
      ],
      21600,
    );
    const day = rebucket(days);
    expect(day.granularity).toBe("day");
    expect(day.buckets.map((b) => b.count)).toEqual([2, 0, 0, 0, 2]);
    const years = payload(
      [
        ["2020-01-01T00:00:00Z", 1],
        ["2026-01-01T00:00:00Z", 1],
      ],
      2592000,
    );
    expect(rebucket(years).granularity).toBe("native");
    // A forced finer granularity than the server bucket cannot be split.
    expect(rebucket(years, "hour").granularity).toBe("native");
  });

  it("turns a bar range into an inclusive ISO range in either drag direction", () => {
    const { buckets } = rebucket(
      payload(
        [
          ["2026-10-01T10:00:00Z", 1],
          ["2026-10-01T12:00:00Z", 1],
        ],
        3600,
      ),
    );
    expect(rangeOf(buckets, 2, 0)).toEqual({
      from: "2026-10-01T10:00:00.000Z",
      to: "2026-10-01T12:59:59.999Z",
    });
  });

  it("builds category bars from the run tree and from rows", () => {
    const tree: RunTree = {
      run_id: "r",
      root: {},
      nodes: [
        {
          id: "artifacts",
          label: "아티팩트",
          count: 9,
          collection: "artifacts",
          children: [
            {
              id: "artifacts-group:comm",
              label: "커뮤니케이션",
              count: 9,
              children: [
                {
                  id: "artifacts:mobile-export",
                  label: "모바일",
                  count: 7,
                  kind: "mobile-export",
                  collection: "artifacts",
                  children: [
                    {
                      id: "t1",
                      label: "mobile-app",
                      count: 2,
                      kind: "mobile-export",
                      artifact_type: "mobile-app",
                    },
                    {
                      id: "t2",
                      label: "mobile-message",
                      count: 5,
                      kind: "mobile-export",
                      artifact_type: "mobile-message",
                    },
                  ],
                },
                { id: "artifacts:email", label: "이메일", count: 2, kind: "email", collection: "artifacts" },
              ],
            },
          ],
        },
      ],
    };
    expect(barsFromTree(tree, undefined).map((b) => [b.kind, b.count])).toEqual([
      ["mobile-export", 7],
      ["email", 2],
    ]);
    expect(barsFromTree(tree, "mobile-export").map((b) => [b.artifactType, b.count])).toEqual([
      ["mobile-message", 5],
      ["mobile-app", 2],
    ]);
    const rows = [
      row({ rowKey: "1", sourcePath: "a.PDF" }),
      row({ rowKey: "2", sourcePath: "b.pdf" }),
      row({ rowKey: "3", sourcePath: "c" }),
    ];
    expect(barsFromRows(rows, "files").map((b) => [b.label, b.count])).toEqual([
      [".pdf", 2],
      ["(확장자 없음)", 1],
    ]);
  });
});

describe("HistogramView (timeline)", () => {
  const timeline = payload(
    [
      ["2026-10-01T10:00:00Z", 2],
      ["2026-10-01T11:00:00Z", 6],
      ["2026-10-01T12:00:00Z", 1],
    ],
    3600,
  );

  function captureFilterEvents() {
    const details: unknown[] = [];
    const listener = (event: Event) => details.push((event as CustomEvent).detail);
    window.addEventListener("rapidtriage:filter", listener);
    return { details, off: () => window.removeEventListener("rapidtriage:filter", listener) };
  }

  it("emits rapidtriage:filter for a dragged range and for keyboard selection", async () => {
    useGridLocalStore.setState((s) => ({ route: { ...s.route, collection: { id: "timeline" } } }));
    installFetch({ "/timeline-histogram": () => jsonResponse(timeline) });
    const events = captureFilterEvents();
    renderQ(<HistogramView />);
    const group = await screen.findByRole("group", { name: /타임라인 히스토그램, 막대 3개/ });
    const bars = Array.from(group.querySelectorAll<HTMLButtonElement>("button.hist-bar"));
    expect(bars).toHaveLength(3);
    expect(bars[1]?.getAttribute("aria-label")).toMatch(/6건$/);
    expect(bars.filter((b) => b.tabIndex === 0)).toHaveLength(1);

    fireEvent.mouseDown(bars[0] as HTMLElement, { button: 0 });
    fireEvent.mouseEnter(bars[1] as HTMLElement);
    fireEvent.mouseUp(bars[1] as HTMLElement);
    expect(events.details.at(-1)).toEqual({
      from: "2026-10-01T10:00:00.000Z",
      to: "2026-10-01T11:59:59.999Z",
    });

    act(() => bars[1]?.focus());
    fireEvent.keyDown(bars[1] as HTMLElement, { key: "Escape" }); // clears the dragged range
    expect(bars.some((b) => b.getAttribute("aria-pressed") === "true")).toBe(false);
    fireEvent.keyDown(bars[1] as HTMLElement, { key: "ArrowRight", shiftKey: true });
    expect(document.activeElement).toBe(bars[2]);
    fireEvent.keyDown(bars[2] as HTMLElement, { key: "Enter" });
    expect(events.details.at(-1)).toEqual({
      from: "2026-10-01T11:00:00.000Z",
      to: "2026-10-01T12:59:59.999Z",
    });
    events.off();
  });

  it("labels the current server filter and opens only the clipped bucket in the grid", async () => {
    useGridLocalStore.setState((s) => ({ route: { ...s.route, collection: { id: "timeline" } } }));
    useAppStore.getState().patchRoute({ runId: "run-1", collection: "timeline", view: "histogram" });
    const from = "2026-10-01T10:24:00.000Z";
    const calls = installFetch({
      "/timeline-histogram": (url) =>
        jsonResponse(
          url.searchParams.has("partial")
            ? {
                ...payload([["2026-10-01T10:00:00Z", 1]], 3600),
                total_events: 9,
                matched_events: 1,
                partial_events: 1,
                plot_start: from,
                plot_end: "2026-10-02T00:00:00Z",
              }
            : timeline,
        ),
    });
    renderQ(<HistogramView />);
    expect(await screen.findByText(/전체 처리 작업 기준 · 이벤트 9건 중 막대 9건/)).toBeTruthy();
    act(() => useAppStore.getState().patchRoute({ from, partial: true, weekdays: ["thu", "fri"] }));
    expect(
      await screen.findByText(/현재 필터 기준 · 이벤트 1건 중 막대 1건 · 집계 대상 중 부분 결과 1건/),
    ).toBeTruthy();
    const params = new URL(calls.at(-1)?.url ?? "", "http://localhost").searchParams;
    expect(params.get("from")).toBe(from);
    expect(params.get("partial")).toBe("1");
    expect(params.getAll("weekday")).toEqual(["thu", "fri"]);
    expect(params.get("tz")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /1건$/ }));
    const route = useAppStore.getState().route;
    expect(route.view).toBeUndefined();
    expect(route.from).toBe(from);
    expect(route.to).toBe("2026-10-01T10:59:59.999Z");
    expect(route.partial).toBe(true);
    expect(route.weekdays).toEqual(["thu", "fri"]);
  });

  it.each([
    { q: "needle" },
    { statuses: ["relevant" as const] },
    { tags: ["hot"] },
    { types: ["alpha"] },
    { q: "needle", path: "synthetic", partial: true },
  ])("counts the grid matches and keeps their conditions on click %j", async (condition) => {
    useGridLocalStore.setState((s) => ({ route: { ...s.route, collection: { id: "timeline" } } }));
    useAppStore
      .getState()
      .patchRoute({ runId: "run-1", collection: "timeline", view: "histogram", ...condition });
    const start = "2025-01-01T00:00:00Z";
    const events = [
      { record_index: 2, timestamp: start, summary: "needle", event_type: "alpha", path: "/synthetic/a" },
      { record_index: 5, timestamp: "2025-01-01T00:30:00Z", summary: "other", event_type: "beta" },
    ];
    const calls = installFetch({
      "/timeline-histogram": () =>
        jsonResponse({ ...payload([[start, 2]], 3600), matched_events: 2, supports_histogram_rows: true }),
      "/timeline": (url) => {
        const offset = Number(url.searchParams.get("offset"));
        return jsonResponse({
          events: events.slice(offset, offset + 1),
          pagination: { has_more: offset === 0, total: 2 },
          matched: 2,
          histogram_rows: [{ time: Date.parse(events[offset]?.timestamp ?? "") / 1000, partial: true }],
        });
      },
      "/review-map": () =>
        jsonResponse({
          marks: [
            { collection: "timeline", kind: "", locator: "/events/2", status: "relevant", tags: ["hot"] },
          ],
        }),
    });
    renderQ(<HistogramView />);
    expect(await screen.findByText(/현재 필터 기준 · 이벤트 1건 중 막대 1건/)).toBeTruthy();
    const pages = calls.filter((call) => call.url.includes("/timeline?"));
    expect(pages).toHaveLength(2);
    for (const page of pages) {
      const params = new URL(page.url, "http://localhost").searchParams;
      expect(params.get("histogram_rows")).toBe("1");
      if ("partial" in condition) expect(params.get("partial")).toBe("1");
    }
    fireEvent.click(screen.getByRole("button", { name: /1건$/ }));
    expect(useAppStore.getState().route).toMatchObject({ ...condition, from: "2025-01-01T00:00:00.000Z" });
  });

  it("discloses the whole-run fallback and clears grid-only filters on bucket drilldown", async () => {
    useGridLocalStore.setState((s) => ({ route: { ...s.route, collection: { id: "timeline" } } }));
    useAppStore.getState().patchRoute({
      runId: "run-1",
      collection: "timeline",
      view: "histogram",
      path: "synthetic",
      q: "sample",
      partial: true,
    });
    const calls = installFetch({ "/timeline-histogram": () => jsonResponse(timeline) });
    renderQ(<HistogramView />);
    expect(await screen.findByText(/전체 처리 작업 기준 \(행 필터 미적용\) · 이벤트 9건/)).toBeTruthy();
    expect(calls[0]?.url).toBe("/api/runs/run-1/timeline-histogram");
    fireEvent.click(screen.getByRole("button", { name: /6건$/ }));
    const route = useAppStore.getState().route;
    expect(route.view).toBeUndefined();
    expect(route.path).toBeUndefined();
    expect(route.q).toBeUndefined();
    expect(route.partial).toBeUndefined();
    expect(route.from).toBe("2026-10-01T11:00:00.000Z");
    expect(route.to).toBe("2026-10-01T11:59:59.999Z");
  });

  it("shows the descriptive empty state when no event has a usable time", async () => {
    useGridLocalStore.setState((s) => ({ route: { ...s.route, collection: { id: "timeline" } } }));
    installFetch({
      "/timeline-histogram": () =>
        jsonResponse({ ...payload([], 3600), parsed_events: 0, unparsed_events: 4 }),
    });
    renderQ(<HistogramView />);
    expect(await screen.findByText("플롯할 타임라인 데이터가 없습니다.")).toBeTruthy();
    expect(screen.getByText(/시각을 해석할 수 없는 이벤트 4건/)).toBeTruthy();
  });
});

describe("day-bar drilldown across a fall-back into the previous date", () => {
  const rows = [
    { id: "A", time: "2009-11-01T02:45:00Z" }, // October 31, 23:15 after the fold
    { id: "B", time: "2009-11-01T03:45:00Z" }, // November 1, 00:15
  ];
  const timeline = payload(
    rows.map(({ time }) => [time, 1]),
    300,
  );

  it.each([
    ["2009-10-31", "A", "02:45:00.000", "02:49:59.999"],
    ["2009-11-01", "B", "03:45:00.000", "03:49:59.999"],
  ])("opens exactly the one row counted on %s", async (localDate, id, start, end) => {
    useGridLocalStore.setState((s) => ({ route: { ...s.route, collection: { id: "timeline" } } }));
    useAppStore.getState().patchRoute({
      runId: "run-1",
      collection: "timeline",
      view: "histogram",
      tz: "America/St_Johns",
    });
    installFetch({ "/timeline-histogram": () => jsonResponse(timeline) });
    renderQ(<HistogramView />);
    fireEvent.change(await screen.findByRole("combobox", { name: "단위" }), { target: { value: "day" } });
    const bar = screen.getByRole("button", { name: new RegExp(`^${localDate} .*1건$`) });
    fireEvent.click(bar);
    const { view, from, to } = useAppStore.getState().route;
    expect(view).toBeUndefined();
    const ids = rows
      .filter(
        ({ time }) => Date.parse(time) >= Date.parse(from ?? "") && Date.parse(time) <= Date.parse(to ?? ""),
      )
      .map((row) => row.id);
    expect(ids).toEqual([id]);
    expect([from, to]).toEqual([`2009-11-01T${start}Z`, `2009-11-01T${end}Z`]);
  });
});
