// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useToastStore } from "../../components/toastStore";
import type { GridRow } from "../../contracts/collection";
import type { CommandContext } from "../../contracts/command";
import { useAppStore } from "../../state/store";
import { useAnalysisStore } from "../analysis/store";
import { useFilterStore } from "../filters/filterStore";
import { getRegisteredCommand, useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import { GridEmptyFilters } from "./GridEmpty";
import { OCR_SELECTED_COMMAND } from "./gridCommands";
import { ROW_MENU_PIVOT_IDS } from "./RowMenu";
import { applyReviewAction } from "./reviewActions";
import {
  deferred,
  fileCandidates,
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "./testSupport";

const announceMock = vi.hoisted(() => vi.fn());
vi.mock("../../a11y", () => ({ announce: announceMock }));

let restoreLayout: () => void;

beforeEach(() => {
  resetGridStore();
  restoreLayout = mockLayout();
});
afterEach(() => {
  cleanup();
  restoreLayout();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const rows = () => screen.queryAllByRole("row").filter((r) => r.hasAttribute("data-index"));
const rowAt = (i: number) => rows().find((r) => r.getAttribute("data-index") === String(i)) as HTMLElement;
const focusedRows = () => rows().filter((r) => r.tabIndex === 0);

async function renderFiles(total = 600) {
  const calls = installFetch({
    "/files": filesHandler(total),
    "/case-db/ensure": () => jsonResponse({ database: "D:/out/rapidtriage-case.db", case_id: "run-out" }),
    "/review-batch": () => jsonResponse({ ok: true }),
  });
  const view = renderWithClient(<DataGrid />);
  await waitFor(() => expect(rows().length).toBeGreaterThan(0));
  return { calls, ...view };
}

function ctx(): CommandContext {
  const s = useGridLocalStore.getState();
  return {
    runId: "run-1",
    collection: "files",
    selectedRowKeys: [...s.selectedKeys],
    focusedRowKey: s.focusedRowKey,
    viewerHasTarget: s.target !== null,
    runIsActive: false,
  };
}

it("does not export stale tagged rows while a review refresh is pending", async () => {
  const previous = useAppStore.getState().route;
  useAppStore.setState({ route: { ...previous, report: false } });
  let pending = false;
  const { promise: refresh, resolve } = deferred<Response>();
  const marks = [{ target_type: "file_record", target_id: "1", path: "/synthetic/a", tags: ["A"] }];
  const calls = installFetch({
    "/review-map": () => (pending ? refresh : jsonResponse({ marks })),
    "/case": () => jsonResponse({ exists: false, case: null }),
    "/export-context": () => jsonResponse({}),
  });
  try {
    const { client } = renderWithClient(<DataGrid collection={{ id: "review" }} />);
    await waitFor(() => expect(rows()).toHaveLength(1));
    fireEvent.keyDown(rowAt(0), { key: "a", ctrlKey: true });
    act(() => useAppStore.setState({ route: { ...previous, report: true } }));
    const button = screen.getByTestId("report-download") as HTMLButtonElement;
    await waitFor(() => expect(button.disabled).toBe(false));
    expect(calls.some((call) => call.url.includes("report=1"))).toBe(true);
    pending = true;
    const invalidated = client.invalidateQueries({ queryKey: ["collection", "run-1", "review"] });
    await waitFor(() => expect(button.disabled).toBe(true));
    await act(async () => {
      resolve(jsonResponse({ marks: [] }));
      await invalidated;
    });
    await waitFor(() => expect(rows()).toHaveLength(0));
    expect(button.disabled).toBe(true);
  } finally {
    resolve(jsonResponse({ marks: [] }));
    useAppStore.setState({ route: previous });
  }
});

it("previews the sole selected CSV row even while another row has the grid cursor", async () => {
  const previous = useAppStore.getState().route;
  useAppStore.setState({ route: { ...previous, report: true } });
  try {
    await renderFiles(2);
    fireEvent.mouseDown(rowAt(0), { button: 0 });
    fireEvent.click(within(rowAt(1)).getByRole("checkbox"));

    const report = within(screen.getByRole("region", { name: "보고서 초안" }));
    const details = report.getByText(/선택한 행 ·/).closest("details");
    expect(details?.open).toBe(true);
    expect(details?.textContent).toContain("file-1.txt");
    expect(details?.textContent).not.toContain("file-0.txt");
    expect(rowAt(0).tabIndex).toBe(0);

    fireEvent.click(within(rowAt(0)).getByRole("checkbox"));
    expect(report.getByText(/현재 행 ·/).closest("details")?.open).toBe(false);
  } finally {
    useAppStore.setState({ route: previous });
  }
});

describe("DataGrid ARIA", () => {
  it("exposes grid/row/gridcell with total rowcount, rowindex, selected state and one tab stop", async () => {
    await renderFiles(600);
    const grid = screen.getByRole("grid");
    expect(grid.getAttribute("aria-rowcount")).toBe("601"); // total + header row
    expect(grid.getAttribute("aria-multiselectable")).toBe("true");
    expect(Number(grid.getAttribute("aria-colcount"))).toBeGreaterThan(2);
    expect(screen.getAllByRole("columnheader").length).toBeGreaterThan(2);
    const first = rowAt(0);
    expect(first.getAttribute("aria-rowindex")).toBe("2");
    expect(first.getAttribute("aria-selected")).toBe("false");
    expect(within(first).getAllByRole("gridcell").length).toBeGreaterThan(2);
    // Roving tabindex: exactly one row is tabbable.
    expect(focusedRows()).toHaveLength(1);
    expect(focusedRows()[0]).toBe(first);
  });

  it("announces one polite sentence through announce() and renders no live region of its own", async () => {
    const { container } = await renderFiles(600);
    await waitFor(() => expect(announceMock).toHaveBeenCalledWith("600건"));
    expect(container.querySelector("[aria-live]")).toBeNull();
    expect(container.querySelector("[role=status]:not([aria-label])")).toBeNull();
  });

  it("header buttons set aria-sort and the footer says sorting uses the loaded rows", async () => {
    await renderFiles(600);
    const header = screen
      .getAllByRole("columnheader")
      .find((h) => h.textContent?.includes("크기")) as HTMLElement;
    expect(header.getAttribute("aria-sort")).toBe("none");
    fireEvent.click(within(header).getByRole("button"));
    expect(header.getAttribute("aria-sort")).toBe("ascending");
    expect(screen.getByText(/정렬은 불러온 [0-9]+행 기준/)).toBeTruthy();
    fireEvent.click(within(header).getByRole("button"));
    expect(header.getAttribute("aria-sort")).toBe("descending");
    // Descending size: file sizes grow with the index, so row titles count down.
    const n = (i: number) =>
      Number(/file-(\d+)/.exec(within(rowAt(i)).getAllByRole("gridcell")[1]?.textContent ?? "")?.[1]);
    expect(n(0)).toBeGreaterThan(n(1));
    expect(n(1)).toBeGreaterThan(n(2));
    fireEvent.click(within(header).getByRole("button"));
    expect(header.getAttribute("aria-sort")).toBe("none");
  });
});

describe("DataGrid keyboard", () => {
  it("J on the grid container (no row focused yet) moves the roving row and focuses it", async () => {
    await renderFiles();
    const grid = screen.getByRole("grid");
    fireEvent.keyDown(grid, { key: "j" });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(1)));
    expect(focusedRows()).toEqual([rowAt(1)]);
  });

  it("ArrowDown/ArrowUp and J/K move the focused row and the tab stop", async () => {
    await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown" });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(1)));
    expect(focusedRows()).toEqual([rowAt(1)]);
    fireEvent.keyDown(rowAt(1), { key: "j" });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(2)));
    fireEvent.keyDown(rowAt(2), { key: "k" });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(1)));
    fireEvent.keyDown(rowAt(1), { key: "ArrowUp" });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(0)));
    // Clamped at the top.
    fireEvent.keyDown(rowAt(0), { key: "ArrowUp" });
    expect(focusedRows()).toEqual([rowAt(0)]);
  });

  it("Home/End/PageDown jump; End loads the last server page", async () => {
    const { calls } = await renderFiles(600);
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: "PageDown" });
    await waitFor(() =>
      expect(Number((document.activeElement as HTMLElement).dataset.index)).toBeGreaterThan(3),
    );
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "End" });
    await waitFor(() => expect((document.activeElement as HTMLElement).dataset.index).toBe("599"));
    expect(calls.some((c) => c.url.includes("offset=500"))).toBe(true);
    expect(rowAt(599).getAttribute("aria-rowindex")).toBe("601");
    fireEvent.keyDown(rowAt(599), { key: "Home" });
    await waitFor(() => expect((document.activeElement as HTMLElement).dataset.index).toBe("0"));
  });

  it("Space toggles selection of the focused row; Shift+Arrow extends a range", async () => {
    await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: " " });
    expect(rowAt(0).getAttribute("aria-selected")).toBe("true");
    fireEvent.keyDown(rowAt(0), { key: " " });
    expect(rowAt(0).getAttribute("aria-selected")).toBe("false");
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(1)));
    fireEvent.keyDown(rowAt(1), { key: "ArrowDown", shiftKey: true });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(2)));
    expect([0, 1, 2, 3].map((i) => rowAt(i).getAttribute("aria-selected"))).toEqual([
      "true",
      "true",
      "true",
      "false",
    ]);
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(3);
  });

  it("a click moves the cursor without ticking the box; Ctrl-click and Shift-click select (F3)", async () => {
    await renderFiles();
    fireEvent.mouseDown(rowAt(2));
    // The cursor (J/K row, the viewer's row) moved; the checkbox did not.
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(0);
    expect(rowAt(2).classList.contains("is-focused")).toBe(true);
    expect(rowAt(2).getAttribute("aria-selected")).toBe("false");
    expect((within(rowAt(2)).getByRole("checkbox") as HTMLInputElement).checked).toBe(false);
    expect(useGridLocalStore.getState().target?.ref.locator).toBe("/candidates/2");
    fireEvent.mouseDown(rowAt(2), { ctrlKey: true });
    fireEvent.mouseDown(rowAt(4), { ctrlKey: true });
    expect([...useGridLocalStore.getState().selectedKeys]).toEqual([
      "files:/candidates/2",
      "files:/candidates/4",
    ]);
    // A plain click keeps the ticked rows ticked and only moves the cursor.
    fireEvent.mouseDown(rowAt(5));
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(2);
    expect(rowAt(5).classList.contains("is-focused")).toBe(true);
    expect(rowAt(4).classList.contains("is-focused")).toBe(false);
    fireEvent.mouseDown(rowAt(6), { shiftKey: true });
    // Range from the anchor (the clicked row 5) to row 6 replaces the selection.
    expect([...useGridLocalStore.getState().selectedKeys].sort()).toEqual([
      "files:/candidates/5",
      "files:/candidates/6",
    ]);
  });

  it("opening the row's context menu does not tick its checkbox (F3)", async () => {
    await renderFiles();
    fireEvent.contextMenu(rowAt(3));
    expect(useGridLocalStore.getState().selectedKeys.size).toBe(0);
    expect(rowAt(3).classList.contains("is-focused")).toBe(true);
    expect(screen.getByRole("menu")).toBeTruthy();
  });

  it("the row menu's OCR targets the right-clicked row unless the ticked rows hold it (review #99 P2)", async () => {
    installFetch({
      "/files": (url) => {
        const offset = Number(url.searchParams.get("offset") ?? 0);
        const limit = Number(url.searchParams.get("limit") ?? 0);
        const candidates = fileCandidates(offset, Math.min(offset + limit, 20)).map((c) => ({
          ...c,
          path: c.path.replace(/\.txt$/, ".png"),
          name: c.name.replace(/\.txt$/, ".png"),
          extension: ".png",
        }));
        return jsonResponse({ candidates, total: 20, offset, limit });
      },
    });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(rows().length).toBeGreaterThan(0));
    useAnalysisStore.setState({ dialog: null });
    const runMenuOcr = (index: number) => {
      fireEvent.contextMenu(rowAt(index));
      // OCR sits one level in (고급…), with the other rare per-row actions.
      fireEvent.click(screen.getByRole("menuitem", { name: /고급…/ }));
      const item = within(screen.getByRole("menu"))
        .getAllByRole("menuitem")
        .find((i) => i.querySelector(".menu-item-label")?.textContent === "선택 행 OCR 실행") as HTMLElement;
      expect(item.getAttribute("aria-disabled")).toBeNull();
      fireEvent.click(item);
      return useAnalysisStore.getState().dialog?.preset;
    };
    // Nothing ticked: the right-clicked row.
    expect(runMenuOcr(4)).toEqual({ locators: ["/candidates/4"] });
    // Rows 1 and 2 ticked, row 3 right-clicked: row 3 alone, never the earlier ticks.
    fireEvent.mouseDown(rowAt(1), { ctrlKey: true });
    fireEvent.mouseDown(rowAt(2), { ctrlKey: true });
    expect(runMenuOcr(3)).toEqual({ locators: ["/candidates/3"] });
    // A ticked row right-clicked: the whole selection (as the menu's review items do).
    expect(runMenuOcr(1)).toEqual({ locators: ["/candidates/1", "/candidates/2"] });
    // The BatchBar / palette command still runs on the selection.
    fireEvent.contextMenu(rowAt(5));
    void getRegisteredCommand(OCR_SELECTED_COMMAND)?.run(ctx());
    expect(useAnalysisStore.getState().dialog?.preset).toEqual({
      locators: ["/candidates/1", "/candidates/2"],
    });
    useAnalysisStore.setState({ dialog: null });
  });

  it("Enter publishes the ViewerTarget and requests viewer focus", async () => {
    await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown" });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(1)));
    fireEvent.keyDown(rowAt(1), { key: "Enter" });
    const s = useGridLocalStore.getState();
    expect(s.viewerFocusRequests).toBe(1);
    expect(s.target?.runId).toBe("run-1");
    expect(s.target?.ref).toEqual({ collection: "files", locator: "/candidates/1" });
    expect(s.target?.sourcePath).toBe("C:/evidence/dir1/file-1.txt");
  });

  it("J then an immediate mark applies to the NEW row (identity is published synchronously)", async () => {
    const { calls } = await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: "j" });
    // No waiting: the viewer target and focused row are already the new row.
    const s = useGridLocalStore.getState();
    expect(s.target?.ref.locator).toBe("/candidates/1");
    expect(s.focusedRow?.rowKey).toBe("files:/candidates/1");
    expect(s.viewerFocusRequests).toBe(0);
    await applyReviewAction("run-1", [s.focusedRow as GridRow], "relevant");
    const post = calls.find((c) => c.url.includes("/review-batch"));
    expect(post?.body).toMatchObject({
      run_id: "run-1",
      targets: [{ collection: "files", locator: "/candidates/1" }],
      status: "relevant",
    });
  });

  it("/ focuses the filter input (not while typing elsewhere)", async () => {
    await renderFiles();
    fireEvent.keyDown(document.body, { key: "/" });
    expect(document.activeElement).toBe(screen.getByPlaceholderText(/이 목록에서 찾기/));
  });

  it("Shift+F10 opens the row menu on 원본 보기 · 인용 복사 · 같은 출처 행 · the verdicts; Esc closes it", async () => {
    await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: "F10", shiftKey: true });
    const menu = await screen.findByRole("menu", { name: "행 메뉴" });
    expect(screen.getAllByRole("button", { name: "행 메뉴" })[0]?.getAttribute("aria-expanded")).toBe("true");
    const items = within(menu).getAllByRole("menuitem");
    // Review #13: right-aligned key hints from the registry, and a disabled item's reason line.
    const keys = Object.fromEntries(
      items.map((i) => [
        i.querySelector(".menu-item-label")?.textContent,
        i.querySelector(".menu-item-kbd")?.textContent,
      ]),
    );
    expect(keys).toMatchObject({
      "원본 보기": "Enter",
      "관련 있음 표시": "R",
      "재검토 표시": "I",
      "제외 표시": "X",
      북마크: "B",
      "보고서 포함 표시": "Shift R",
    });
    // Everything an examiner does on nearly every row is one click in; the rest is one level in.
    // 인용 복사 stays one click: citing the row is part of recording evidence, not a rare action.
    expect(items.map((i) => i.dataset.command)).toEqual([
      "grid.openSource",
      "grid.copyCitation",
      "grid.sameSource",
      "grid.row.relevant",
      "grid.row.needs-review",
      "grid.row.excluded",
      "grid.row.include-in-report",
      "grid.row.bookmark",
      "grid.row.tag",
      "grid.menu.pivot",
      "grid.menu.advanced",
    ]);
    // Review items are always listed and enabled for a row with a run-output locator.
    const relevant = within(menu).getByRole("menuitem", { name: "관련 있음 표시" });
    expect(relevant.getAttribute("aria-disabled")).toBeNull();

    // 고급…: the rarer per-row actions, with a disabled entry's reason line and a 뒤로 entry.
    fireEvent.click(within(menu).getByRole("menuitem", { name: /고급…/ }));
    const advanced = screen.getByRole("menu", { name: "행 메뉴" });
    expect(
      within(advanced)
        .getAllByRole("menuitem")
        .map((i) => i.dataset.command),
    ).toEqual([
      "grid.menu.back",
      "grid.openHex",
      "grid.copyPath",
      "grid.showInTimeline",
      "grid.row.ocr",
      // 한 행만 추출: 떠 있는 막대는 두 행 이상일 때만 나오므로 여기가 유일한 길이다.
      "grid.row.extract",
    ]);
    const ocr = within(advanced)
      .getAllByRole("menuitem")
      .find((i) => i.dataset.command === "grid.row.ocr") as HTMLElement;
    expect(ocr.querySelector(".menu-item-reason")?.textContent).toBe(
      ocr.getAttribute("data-disabled-reason"),
    );
    // 뒤로 returns to the first level, 피벗… holds the nine record pivots (viewer redesign §5).
    fireEvent.click(within(advanced).getByRole("menuitem", { name: "뒤로" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /피벗…/ }));
    const pivots = within(screen.getByRole("menu", { name: "행 메뉴" }))
      .getAllByRole("menuitem")
      .map((i) => i.dataset.command)
      .slice(1);
    expect(pivots).toEqual([...ROW_MENU_PIVOT_IDS]);
    // Each pivot is a registered command as well: the palette reaches it without the menu.
    for (const id of ROW_MENU_PIVOT_IDS) expect(getRegisteredCommand(id), id).toBeDefined();
    fireEvent.keyDown(screen.getByRole("menu", { name: "행 메뉴" }), { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
  });

  it("Home and End in the row menu focus its first and last item", async () => {
    await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: "F10", shiftKey: true });
    const menu = await screen.findByRole("menu", { name: "행 메뉴" });
    const items = within(menu).getAllByRole("menuitem");
    const middle = items[3] as HTMLElement;
    middle.focus();
    fireEvent.keyDown(middle, { key: "End" });
    expect(document.activeElement).toBe(items[items.length - 1]);
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Home" });
    expect(document.activeElement).toBe(items[0]);
  });

  it("grid CSS never hides the ⋯ row-menu button from hit-testing (transparent until hover/focus)", () => {
    const gridCss = ["grid.css", "gridStates.css", "gridColumns.css"]
      .map((file) => readFileSync(join(process.cwd(), "src/features/grid", file), "utf8"))
      .join("\n");
    const rules = [...gridCss.matchAll(/([^{}]*\.grid-rowmenu-btn[^{}]*)\{([^}]*)\}/g)];
    expect(rules.length).toBeGreaterThan(0);
    for (const [, , body] of rules) {
      expect(body).not.toMatch(/visibility\s*:\s*hidden|display\s*:\s*none|pointer-events\s*:\s*none/);
    }
    // Review #9: opacity 0 at rest, back to 1 on row hover / focus (always hit-testable, 20×20).
    const shown = rules.find(([, selector]) => /\.grid-row:hover \.grid-rowmenu-btn/.test(selector ?? ""));
    expect(shown?.[2]).toMatch(/opacity:\s*1/);
    expect(shown?.[1]).toMatch(/:focus-within/);
  });

  it("a row-menu review item marks the menu's row (case-DB review-batch)", async () => {
    const { calls } = await renderFiles();
    rowAt(2).focus();
    fireEvent.mouseDown(rowAt(2), { button: 0 });
    fireEvent.keyDown(rowAt(2), { key: "F10", shiftKey: true });
    const menu = await screen.findByRole("menu", { name: "행 메뉴" });
    fireEvent.click(within(menu).getByRole("menuitem", { name: "관련 있음 표시" }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith("/review-batch"))).toBe(true));
    const batch = calls.find((c) => c.url.endsWith("/review-batch"));
    expect(batch?.body).toMatchObject({
      status: "relevant",
      targets: [{ collection: "files", locator: "/candidates/2" }],
    });
  });

  it("the ⋯ row-menu button is a real, always-rendered button that opens the menu on click", async () => {
    await renderFiles();
    const buttons = screen.getAllByRole("button", { name: "행 메뉴" });
    expect(buttons.length).toBe(rows().length);
    const button = buttons[1] as HTMLButtonElement;
    // Never hidden from hit-testing: no hidden/display toggles on the control itself.
    expect(button.hidden).toBe(false);
    expect(button.style.visibility).toBe("");
    expect(button.style.display).toBe("");
    expect(button.getAttribute("aria-haspopup")).toBe("menu");
    expect(button.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(button);
    const menu = await screen.findByRole("menu", { name: "행 메뉴" });
    // 3 row actions + 6 review marks(태그 포함) + 피벗… + 고급… (+ contextual entries that apply):
    // the 9 pivots and the 5 rarer actions (추출 포함) are one level in.
    expect(within(menu).getAllByRole("menuitem")).toHaveLength(11);
    const trigger = screen.getAllByRole("button", { name: "행 메뉴" })[1] as HTMLButtonElement;
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
    expect(trigger.getAttribute("aria-controls")).toBe(menu.id);
    expect(document.activeElement).toBe(within(menu).getAllByRole("menuitem")[0]);
    // The same trigger toggles it closed again.
    fireEvent.mouseDown(trigger);
    expect(screen.queryByRole("menu")).not.toBeNull();
    expect(trigger.isConnected).toBe(true);
    fireEvent.click(trigger);
    expect(screen.queryByRole("menu")).toBeNull();
    expect(screen.getAllByRole("button", { name: "행 메뉴" })[1]?.getAttribute("aria-expanded")).toBe(
      "false",
    );
    fireEvent.click(screen.getAllByRole("button", { name: "행 메뉴" })[1] as HTMLButtonElement);
    const reopened = await screen.findByRole("menu", { name: "행 메뉴" });
    expect(useGridLocalStore.getState().focusedRow?.rowKey).toBe("files:/candidates/1");
    fireEvent.keyDown(reopened, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
  });
});

describe("DataGrid filter", () => {
  it("sends the quick filter to the server over all rows and reports it in the footer", async () => {
    const { calls } = await renderFiles(600);
    const input = screen.getByPlaceholderText(/이 목록에서 찾기/);
    fireEvent.change(input, { target: { value: "file-512" } });
    await waitFor(() => expect(calls.some((c) => c.url.includes("q=file-512"))).toBe(true));
    await waitFor(() => expect(screen.getByText(/전체 결과에서 검색/)).toBeTruthy());
    await waitFor(() => expect(rows().length).toBe(1));
    expect(document.querySelector('[data-row-key="files:/candidates/512"]')).toBeTruthy();
    expect(screen.getByText(/필터 결과 1건/)).toBeTruthy();
    expect(screen.queryByText(/서버 필터 미지원/)).toBeNull();
    expect(screen.queryByText(/불러온 [0-9]+행에서만/)).toBeNull();
    fireEvent.change(input, { target: { value: "" } });
    await waitFor(() => expect(screen.queryByText(/전체 결과에서 검색/)).toBeNull());
  });

  it("shows an empty message when nothing matches", async () => {
    await renderFiles(50);
    fireEvent.change(screen.getByPlaceholderText(/이 목록에서 찾기/), {
      target: { value: "zzzz-no-match" },
    });
    await waitFor(() => expect(screen.getByText(/조건에 맞는 행이 없습니다/)).toBeTruthy());
  });

  it("lists the active conditions, releases just one and clears the rest from the empty grid", async () => {
    await renderFiles(8);
    act(() => {
      useGridLocalStore.getState().setRoute({ q: "absent-record" });
      useFilterStore.getState().patchFilters({
        tags: ["synthetic-tag"],
        columns: [{ col: "title", op: ":", value: "absent-title" }],
      });
    });
    const empty = within(await screen.findByTestId("grid-empty"));
    expect(empty.getByRole("list", { name: "적용된 필터" }).closest('[role="grid"]')).toBeNull();
    expect(empty.getByRole("button", { name: /검색어 absent-record 필터 해제/ })).toBeTruthy();
    expect(empty.getByRole("button", { name: /absent-title.*필터 해제/ })).toBeTruthy();
    fireEvent.click(empty.getByRole("button", { name: "태그 synthetic-tag 필터 해제" }));
    expect(useFilterStore.getState().filters.tags).toEqual([]);
    expect(useFilterStore.getState().filters.columns).toHaveLength(1);
    expect(useGridLocalStore.getState().route.q).toBe("absent-record");
    fireEvent.click(empty.getByRole("button", { name: "모든 필터 해제" }));
    await waitFor(() => expect(rows()).toHaveLength(8));
    expect(useGridLocalStore.getState().route.q).toBe("");
    expect(useFilterStore.getState().filters.columns ?? []).toEqual([]);
    expect(document.activeElement).toBe(screen.getByRole("searchbox", { name: "이 목록에서 찾기" }));
  });

  it("keeps an unfiltered empty collection free of filter actions", async () => {
    installFetch({ "/files": filesHandler(0) });
    renderWithClient(<DataGrid />);
    const empty = within(await screen.findByTestId("grid-empty"));
    expect(empty.queryByRole("button", { name: /필터 해제/ })).toBeNull();
  });

  it("preserves the routed phrase when releasing its companion full-text search", () => {
    const original = useAppStore.getState().route;
    try {
      useAppStore
        .getState()
        .patchRoute({ runId: "run-1", collection: "search", q: '("blue phrase") AND (green)' });
      useGridLocalStore.getState().setRoute({
        collection: { id: "search" },
        search: { keywords: ["blue phrase", "green"], combine: "all", mode: "exact" },
      });
      renderWithClient(
        <GridEmptyFilters collection={{ id: "search" }} columnLabel={(id) => id} focusSearch={() => {}} />,
      );
      fireEvent.click(screen.getByRole("button", { name: "검색 green 필터 해제" }));
      expect(useAppStore.getState().route.q).toBe('"blue phrase"');
    } finally {
      act(() => useAppStore.getState().navigate(original, { replace: true }));
    }
  });
});

describe("grid chrome (visual-polish S3 / §0)", () => {
  it("column controls are one 열 설정 overflow at the end of the 조건 줄, outside the ARIA grid", async () => {
    await renderFiles(20);
    const button = screen.getByRole("button", { name: "열 설정" });
    expect(button.closest('[role="grid"]')).toBeNull();
    expect(button.closest("search.filter-bar")).toBeTruthy();
    // No separate column toolbar row any more.
    expect(screen.queryByRole("toolbar", { name: /그리드 도구/ })).toBeNull();
    button.focus();
    fireEvent.click(button);
    const popover = screen.getByRole("dialog", { name: "열 설정" });
    // 열 구성 / 밀도 live in the 조건 panel (viewer-families U-F1).
    expect(within(popover).queryByRole("combobox", { name: "열 구성" })).toBeNull();
    expect(within(popover).getByRole("group", { name: "표시할 열" })).toBeTruthy();
    expect(within(popover).getByTestId("grid-colfilter-toggle")).toBeTruthy();
    expect(document.activeElement).toBe(within(popover).getByTestId("grid-colfilter-toggle"));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "열 설정" })).toBeNull();
    expect(document.activeElement).toBe(button);
    // 밀도 in the 조건 panel; a non-default density shows as a chip with ×.
    fireEvent.click(screen.getByRole("button", { name: /^조건/ }));
    const panel = screen.getByRole("dialog", { name: "조건" });
    fireEvent.change(within(panel).getByRole("combobox", { name: "밀도" }), { target: { value: "compact" } });
    expect(screen.getByRole("region", { name: /그리드$/ }).getAttribute("data-density")).toBe("compact");
    fireEvent.click(screen.getByRole("button", { name: "밀도 촘촘하게 기본값으로 되돌리기" }));
    expect(screen.getByRole("region", { name: /그리드$/ }).getAttribute("data-density")).toBe("default");
  });

  it("the batch bar floats over the grid: selecting does not insert a row above the grid", async () => {
    await renderFiles(20);
    const grid = screen.getByRole("grid");
    const before = grid.previousElementSibling;
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: " " });
    // One row: the viewer and the row menu serve it, no bar (review #2).
    expect(screen.queryByRole("toolbar", { name: "선택 항목 일괄 처리" })).toBeNull();
    expect(screen.getByRole("region", { name: /그리드$/ }).hasAttribute("data-batch")).toBe(false);
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    const bar = screen.getByRole("toolbar", { name: "선택 항목 일괄 처리" });
    // Rendered after the scroll area inside the grid frame (absolutely positioned), never above it.
    expect(grid.previousElementSibling).toBe(before);
    expect(bar.parentElement?.classList.contains("grid-frame")).toBe(true);
    expect(grid.compareDocumentPosition(bar) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByRole("region", { name: /그리드$/ }).hasAttribute("data-batch")).toBe(true);
    // WHY: no verdict is recommended over another.
    expect(within(bar).getByRole("button", { name: "관련 있음" }).className).toBe("button");
    expect(within(bar).getByRole("button", { name: "제외" }).className).toBe("button");
  });
});

describe("DataGrid batch commands", () => {
  it("hides the batch bar with 0 selection and every grid.batch.* command is disabled with a reason", async () => {
    await renderFiles();
    expect(screen.queryByRole("toolbar", { name: "선택 항목 일괄 처리" })).toBeNull();
    for (const action of [
      "relevant",
      "needs-review",
      "excluded",
      "include-in-report",
      "bookmark",
      "tag",
      "extract",
    ]) {
      const command = getRegisteredCommand(`grid.batch.${action}`);
      expect(command, action).toBeDefined();
      expect(command?.disabledReason?.(ctx())).toBe("선택된 행이 없습니다.");
    }
  });

  it("with a selection the bar appears; 관련 posts one case-DB review-batch and updates optimistically", async () => {
    const { calls } = await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(1)));
    const bar = screen.getByRole("toolbar", { name: "선택 항목 일괄 처리" });
    expect(within(bar).getByText("선택 2건")).toBeTruthy();
    expect(getRegisteredCommand("grid.batch.relevant")?.disabledReason?.(ctx())).toBeUndefined();
    fireEvent.click(within(bar).getByRole("button", { name: "관련 있음" }));
    await waitFor(() => expect(calls.filter((c) => c.url.includes("/review-batch"))).toHaveLength(1));
    expect(calls.find((c) => c.url.includes("/review-batch"))?.body).toMatchObject({
      status: "relevant",
      targets: [
        { collection: "files", locator: "/candidates/0" },
        { collection: "files", locator: "/candidates/1" },
      ],
    });
    // The verdict flow announces the result and the undo key (F17) through the shell toast stack.
    await waitFor(() =>
      expect(useToastStore.getState().toasts.some((t) => /관련 있음 2건 · Z 되돌리기/.test(t.text))).toBe(
        true,
      ),
    );
    // The verdict shows in the select column's fixed slot and as the chip's glyph + word (F2).
    expect(
      rowAt(0).querySelector('.grid-cell-select .grid-verdict svg[data-verdict="relevant"]'),
    ).not.toBeNull();
    expect(rowAt(0).getAttribute("aria-description")).toBe("검토 표시: 관련 있음");
  });

  it("rolls the optimistic mark back and shows a Korean error toast when the API fails", async () => {
    installFetch({
      "/files": filesHandler(50),
      "/case-db/ensure": () => jsonResponse({ database: "D:/out/rapidtriage-case.db", case_id: "run-out" }),
      "/review-batch": () => jsonResponse({ detail: "case locked" }, 500),
    });
    renderWithClient(<DataGrid />);
    // WHY: waitFor re-runs its check on every DOM mutation while the evidence rows load; a role query recomputes jsdom styles per row each time, so a plain selector keeps the wait cheap under CPU load.
    await waitFor(() => expect(document.querySelector('[role="row"][data-index="0"]')).not.toBeNull());
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    // Review column is not part of the files preset, so inspect the loaded row model through the toast path.
    const bar = screen.getByRole("toolbar", { name: "선택 항목 일괄 처리" });
    fireEvent.click(within(bar).getByRole("button", { name: "제외" }));
    // Grid feedback goes to the shell toast stack (U-V7).
    await waitFor(() =>
      expect(
        useToastStore.getState().toasts.some((t) => /제외 처리에 실패했습니다\. case locked/.test(t.text)),
      ).toBe(true),
    );
    expect(useToastStore.getState().toasts.some((t) => t.tone === "error")).toBe(true);
  });

  it("추출 is disabled (aria-disabled + reason) when the rows have no source path and clicking explains why", async () => {
    installFetch({
      "/docs": () => jsonResponse({ results: [{ kind: "pdf" }, { kind: "pdf" }], total: 2 }),
    });
    useGridLocalStore.getState().setRoute({ collection: { id: "docs" } });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(rows().length).toBe(2));
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    const extract = screen.getByRole("button", { name: "추출" });
    expect(extract.getAttribute("aria-disabled")).toBe("true");
    expect(extract.getAttribute("title")).toBe("원본 경로가 없는 행입니다.");
    fireEvent.click(extract);
    expect(useToastStore.getState().toasts.at(-1)?.text).toBe("원본 경로가 없는 행입니다.");
  });

  it("speaks a notice when it appears and not again when a list opens later", async () => {
    installFetch({ "/docs": () => jsonResponse({ results: [{ kind: "pdf" }, { kind: "pdf" }], total: 2 }) });
    useGridLocalStore.getState().setRoute({ collection: { id: "docs" } });
    announceMock.mockClear();
    const spoken = () => announceMock.mock.calls.filter(([text]) => text === "원본 경로가 없는 행입니다.");
    const first = renderWithClient(<DataGrid />);
    await waitFor(() => expect(rows().length).toBe(2));
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    fireEvent.click(screen.getByRole("button", { name: "추출" }));
    await waitFor(() => expect(spoken()).toEqual([["원본 경로가 없는 행입니다.", { politeness: "polite" }]]));
    first.unmount();
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(rows().length).toBe(2));
    expect(spoken()).toHaveLength(1);
  });

  it("추출 shows the manifest summary with a ZIP download button", async () => {
    const calls = installFetch({
      "/files": filesHandler(5),
      "/extract/extract-1/file": () => new Response("zip", { status: 200 }),
      "/extract": () =>
        jsonResponse({
          summary: { input_count: 1, selected_count: 1, extracted_count: 1, skipped_count: 1 },
          entries: [],
          skipped: [{ original_path: "C:/x", reason: "missing" }],
          name: "extract-1",
          download_url: "/api/runs/run-1/extract/extract-1/file",
        }),
    });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(rows().length).toBe(5));
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    fireEvent.click(screen.getByRole("button", { name: "추출" }));
    const panel = await screen.findByRole("region", { name: "추출 결과" });
    expect(panel.textContent).toContain("추출 1건 / 선택 1건");
    expect(panel.textContent).toContain("건너뜀 1건");
    expect(within(panel).getByRole("button", { name: "ZIP 내려받기" })).toBeTruthy();
    expect(calls.some((c) => c.url === "/api/runs/run-1/extract" && c.method === "POST")).toBe(true);
  });

  it("the row menu tags the right-clicked row and leaves the ticks as they were", async () => {
    const { calls } = await renderFiles();
    for (const index of [1, 2]) fireEvent.mouseDown(rowAt(index), { ctrlKey: true });
    const ticks = [...useGridLocalStore.getState().selectedKeys];
    const openPrompt = async (index: number) => {
      fireEvent.contextMenu(rowAt(index));
      fireEvent.click(within(screen.getByRole("menu")).getByRole("menuitem", { name: /^태그/ }));
      return screen.findByPlaceholderText("태그 이름");
    };
    const input = await openPrompt(5);
    fireEvent.change(input, { target: { value: "증거" } });
    await act(async () => {
      fireEvent.submit(input.closest("form") as HTMLFormElement);
    });
    await waitFor(() => expect(calls.some((c) => c.url.includes("/review-batch"))).toBe(true));
    expect(calls.find((c) => c.url.includes("/review-batch"))?.body).toMatchObject({
      add_tags: ["증거"],
      targets: [{ collection: "files", locator: "/candidates/5" }],
    });
    expect([...useGridLocalStore.getState().selectedKeys]).toEqual(ticks);
    fireEvent.keyDown(await openPrompt(6), { key: "Escape" });
    expect([...useGridLocalStore.getState().selectedKeys]).toEqual(ticks);
  });

  it("태그 opens a prompt and applies the typed tag to the selection", async () => {
    const { calls } = await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    fireEvent.click(screen.getByRole("button", { name: "태그" }));
    const input = await screen.findByPlaceholderText("태그 이름");
    fireEvent.change(input, { target: { value: "증거" } });
    await act(async () => {
      fireEvent.submit(input.closest("form") as HTMLFormElement);
    });
    await waitFor(() => expect(calls.some((c) => c.url.includes("/review-batch"))).toBe(true));
    expect(calls.find((c) => c.url.includes("/review-batch"))?.body).toMatchObject({ add_tags: ["증거"] });
  });
});

describe("DataGrid notes and AXIOM preset", () => {
  afterEach(() => window.localStorage.removeItem("rapidtriage.grid.preset"));

  it("메모 appears for a multi-selection and saves one note on every selected row", async () => {
    const { calls } = await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    const bar = screen.getByRole("toolbar", { name: "선택 항목 일괄 처리" });
    fireEvent.click(within(bar).getByRole("button", { name: "메모" }));
    const note = await screen.findByPlaceholderText("선택한 2건에 같은 메모를 저장");
    fireEvent.change(note, { target: { value: "동일 사용자 활동" } });
    await act(async () => {
      fireEvent.submit(note.closest("form") as HTMLFormElement);
    });
    await waitFor(() => expect(calls.filter((c) => c.url.includes("/review-batch"))).toHaveLength(1));
    expect(calls.find((c) => c.url.includes("/review-batch"))?.body).toMatchObject({
      note: "동일 사용자 활동",
      targets: [
        { collection: "files", locator: "/candidates/0" },
        { collection: "files", locator: "/candidates/1" },
      ],
    });
    // Grid feedback goes to the shell toast stack (U-V7).
    await waitFor(() =>
      expect(useToastStore.getState().toasts.some((t) => /메모: 2건에 저장했습니다/.test(t.text))).toBe(true),
    );
  });

  it("the persisted AXIOM preset pins the chip column after the select cell and renders status chips", async () => {
    window.localStorage.setItem("rapidtriage.grid.preset", "axiom");
    await renderFiles(20);
    fireEvent.click(screen.getByRole("button", { name: /^조건/ }));
    expect((screen.getByRole("combobox", { name: "열 구성" }) as HTMLSelectElement).value).toBe("axiom");
    // A non-default preset is an applied condition: a chip on the 조건 줄.
    expect(screen.getByRole("button", { name: "열 구성 AXIOM 스타일 기본값으로 되돌리기" })).toBeTruthy();
    expect(screen.getByRole("region", { name: /그리드$/ }).getAttribute("data-preset")).toBe("axiom");
    const headers = screen.getAllByRole("columnheader");
    expect(headers[1]?.textContent).toContain("태그·상태");
    expect(headers[2]?.textContent).toContain("이름");
    const chipCell = rowAt(0).querySelector<HTMLElement>('[data-col="tagstatus"]');
    const titleCell = rowAt(0).querySelector<HTMLElement>('[data-col="title"]');
    expect(chipCell?.classList.contains("grid-cell-first")).toBe(true);
    expect(chipCell?.style.left).toBe("62px");
    expect(titleCell?.classList.contains("grid-cell-first")).toBe(true);
    expect(titleCell?.style.left).toBe("212px");

    // Two rows: the batch bar is for multi-selections (review #2).
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: " " });
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown", shiftKey: true });
    fireEvent.click(screen.getByRole("button", { name: "관련 있음" }));
    await waitFor(() =>
      expect(
        rowAt(0).querySelector('[data-col="tagstatus"] .status-chip[data-status="relevant"]'),
      ).not.toBeNull(),
    );
  });
});

describe("DataGrid row commands", () => {
  it("grid.* row commands report a reason when no row is focused", async () => {
    installFetch({ "/files": filesHandler(0) });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(screen.getByRole("grid")).toBeTruthy());
    for (const id of [
      "grid.openSource",
      "grid.openHex",
      "grid.copyPath",
      "grid.copyCitation",
      "grid.showInTimeline",
      "grid.sameSource",
    ]) {
      expect(getRegisteredCommand(id)?.disabledReason?.(ctx()), id).toBe("행을 먼저 선택하세요.");
    }
  });

  it("같은 출처 행 sets the filter to the row path; 헥스로 보기 publishes preferredMode hex", async () => {
    await renderFiles();
    rowAt(0).focus();
    fireEvent.keyDown(rowAt(0), { key: "ArrowDown" });
    await waitFor(() => expect(document.activeElement).toBe(rowAt(1)));
    await act(async () => {
      await getRegisteredCommand("grid.openHex")?.run(ctx());
    });
    expect(useGridLocalStore.getState().target?.preferredMode).toBe("hex");
    await act(async () => {
      await getRegisteredCommand("grid.sameSource")?.run(ctx());
    });
    expect(useGridLocalStore.getState().route.q).toBe("C:/evidence/dir1/file-1.txt");
  });
});

describe("DataGrid scale", () => {
  it("renders a 281,595-row collection from the first page only and virtualizes the rows", async () => {
    const calls = installFetch({ "/files": filesHandler(281595) });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(rows().length).toBeGreaterThan(0));
    expect(screen.getByRole("grid").getAttribute("aria-rowcount")).toBe("281596");
    // 가상화의 계약은 **DOM 에 든 행 수**다. 28만 행을 다 그리는 퇴행이면 이 수가 터진다.
    //
    // 전에는 벽시계(`performance.now()`)로도 쟀다. 1초로 뒀다가 부하 걸린 병렬 실행에서
    // 떨어져 3초로 늘렸고, 3초도 떨어졌다(이 기계에서 5.6초). 기계가 바쁘면 떨어지는 검사는
    // 퇴행을 잡는 게 아니라 운을 잰다. 아래 세 수가 진짜 계약이고 시간과 무관하게 성립한다.
    expect(rows().length).toBeLessThan(80);
    // 첫 페이지와 미리 받는 다음 페이지 하나뿐. 전체를 받으면 1,127번이 된다.
    await waitFor(() => expect(calls.length).toBeGreaterThanOrEqual(1));
    expect(calls.length).toBeLessThanOrEqual(2);
    expect(calls.every((c) => /offset=(0|250)&limit=250/.test(c.url))).toBe(true);
    await waitFor(() => expect(screen.getByText("281,595건")).toBeTruthy());
  });
});

it("drags a file column by its mapped resize selector", async () => {
  const { features } = JSON.parse(readFileSync(join(process.cwd(), "feature-map.json"), "utf8"));
  const selector = features["grid-resize-{id}"]?.selector.testId;
  expect(selector).toBe("grid-resize-{id}");
  await renderFiles(2);
  const header = screen.getByRole("columnheader", { name: /크기/ });
  const handle = within(header).getByTestId(selector.replace("{id}", header.dataset.col));
  const width = parseFloat(header.style.width);
  fireEvent.mouseDown(handle, { clientX: 100 });
  fireEvent.mouseMove(document, { clientX: 130 });
  fireEvent.mouseUp(document);
  expect(parseFloat(header.style.width)).toBe(width + 30);
});

it.each([false, true])(
  "checks current CSV permission before creating a report download (%s)",
  async (allowed) => {
    const previous = useAppStore.getState().route;
    const createObjectURL = vi.fn(() => "blob:synthetic-report");
    const revokeObjectURL = vi.fn();
    vi.stubGlobal(
      "URL",
      class extends URL {
        static createObjectURL = createObjectURL;
        static revokeObjectURL = revokeObjectURL;
      },
    );
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    try {
      useAppStore.setState({ route: { ...previous, report: false } });
      const marks = [{ target_type: "file_record", target_id: "1", path: "/synthetic/a", tags: ["A"] }];
      const calls = installFetch({
        "/review-map": () => jsonResponse({ marks }),
        "/case": () => jsonResponse({ exists: false, case: null }),
        "/export-context": () => jsonResponse({}),
        "/export-permission": () =>
          allowed ? new Response(null, { status: 204 }) : jsonResponse({ detail: "not allowed" }, 403),
      });
      renderWithClient(<DataGrid collection={{ id: "review" }} />);
      await waitFor(() => expect(rows()).toHaveLength(1));
      fireEvent.keyDown(rowAt(0), { key: "a", ctrlKey: true });
      act(() => useAppStore.setState({ route: { ...previous, report: true } }));
      const button = screen.getByTestId("report-download") as HTMLButtonElement;
      await waitFor(() => expect(button.disabled).toBe(false));
      await act(async () => {
        fireEvent.click(button);
      });
      expect(calls.some((call) => call.url === "/api/runs/run-1/export-permission")).toBe(true);
      if (allowed) {
        await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
      } else {
        expect(createObjectURL).not.toHaveBeenCalled();
        expect(click).not.toHaveBeenCalled();
      }
    } finally {
      click.mockRestore();
      useAppStore.setState({ route: previous });
    }
  },
);
