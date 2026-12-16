import { QueryClient } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { caseCommands, collapseViewerPane, expandViewerPane } from "../commands/builtin";
import { registerCommands, resetCommandRegistry, runCommand } from "../commands/registry";
import type { RowRef } from "../contracts/rowRef";
import { usePopoutHost } from "../features/viewer/popout/host";
import { VIEWER_COLLAPSED_KEY, viewerPaneCollapsed } from "../state/slices/overlays";
import { resetAppStore, useAppStore } from "../state/store";
import { Layout } from "./Layout";

const ROW: RowRef = { collection: "files", locator: "/candidates/3" };
const collapsed = () => viewerPaneCollapsed(useAppStore.getState());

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
});

beforeEach(() => {
  window.sessionStorage.clear();
  window.history.replaceState(null, "", "/v2/");
  resetCommandRegistry();
  resetAppStore({ route: { runId: null, collection: null }, viewerPane: "auto" });
  useAppStore.getState().navigate({ runId: "r1", collection: "files" });
});

afterEach(() => {
  cleanup();
  resetCommandRegistry();
});

function selectRow() {
  useAppStore
    .getState()
    .setViewerTarget({ ref: ROW, runId: "r1", sourcePath: "C:\\x\\a.txt" }, { syncUrl: true });
}

describe("viewer pane collapse state", () => {
  it("collapses while no row is selected and follows the row selection (auto)", () => {
    expect(collapsed()).toBe(true);
    // The automatic first-row target (no `row=`) keeps the rail.
    useAppStore.getState().setViewerTarget({ ref: ROW, runId: "r1", sourcePath: null }, { syncUrl: false });
    expect(collapsed()).toBe(true);
    selectRow();
    expect(useAppStore.getState().route.row).toEqual(ROW);
    expect(collapsed()).toBe(false);
  });

  it("뷰어 접기 persists for the session and wins over a selected row; expand clears it", () => {
    selectRow();
    collapseViewerPane();
    expect(useAppStore.getState().viewerPane).toBe("collapsed");
    expect(window.sessionStorage.getItem(VIEWER_COLLAPSED_KEY)).toBe("1");
    expect(collapsed()).toBe(true);
    expandViewerPane();
    expect(useAppStore.getState().viewerPane).toBe("auto");
    expect(window.sessionStorage.getItem(VIEWER_COLLAPSED_KEY)).toBeNull();
    expect(collapsed()).toBe(false);
  });

  it("an explicit expand without a row keeps the pane open", () => {
    expandViewerPane();
    expect(useAppStore.getState().viewerPane).toBe("open");
    expect(collapsed()).toBe(false);
  });

  it("never collapses in the drawer layout", () => {
    useAppStore.getState().setViewerPane("collapsed");
    useAppStore.getState().setViewerIsDrawer(true);
    expect(collapsed()).toBe(false);
  });

  it("viewer.open expands the collapsed pane (wide) and opens the drawer (narrow)", async () => {
    registerCommands(caseCommands(new QueryClient()));
    selectRow();
    collapseViewerPane();
    expect(await runCommand("viewer.open")).toEqual({ ok: true });
    expect(collapsed()).toBe(false);

    collapseViewerPane();
    useAppStore.getState().setViewerIsDrawer(true);
    expect(await runCommand("viewer.open")).toEqual({ ok: true });
    expect(useAppStore.getState().viewerDrawerOpen).toBe(true);
    // The drawer leaves the wide layout's choice alone.
    expect(useAppStore.getState().viewerPane).toBe("collapsed");
  });
});

describe("Layout viewer rail", () => {
  it("shows the 36px rail without a row and the viewer once a row is selected", () => {
    render(<Layout />);
    const region = screen.getByTestId("viewer-region");
    expect(region.hasAttribute("data-collapsed")).toBe(true);
    expect(screen.getByRole("button", { name: "뷰어 펼치기" })).toBeTruthy();
    act(() => selectRow());
    expect(region.hasAttribute("data-collapsed")).toBe(false);
    expect(screen.queryByTestId("viewer-rail")).toBeNull();
  });

  it("the rail button expands the pane", () => {
    render(<Layout />);
    fireEvent.click(screen.getByRole("button", { name: "뷰어 펼치기" }));
    expect(useAppStore.getState().viewerPane).toBe("open");
    expect(screen.queryByTestId("viewer-rail")).toBeNull();
  });
});

describe("viewer window rail (U-F2)", () => {
  afterEach(() => usePopoutHost.setState({ status: "closed", blocked: false }));

  it("puts 되돌리기 at the top of the rail, clear of the bottom-right toasts, and it brings the pane back", () => {
    selectRow();
    render(<Layout />);
    act(() => usePopoutHost.setState({ status: "open" }));
    const rail = screen.getByTestId("viewer-popout-rail");
    const back = screen.getByTestId("viewer-popout-return");
    const text = rail.querySelector(".viewer-rail-text") as HTMLElement;
    // Document order: both buttons before the vertical text.
    expect(back.compareDocumentPosition(text) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    act(() => fireEvent.click(back));
    expect(usePopoutHost.getState().status).toBe("closed");
    expect(screen.queryByTestId("viewer-popout-rail")).toBeNull();
  });
});

it("matches only the current layout's mapped tree separator", async () => {
  const { useViewPrefs } = await import("../features/review/viewPrefs");
  const { default: map } = await import("../../feature-map.json");
  // @ts-expect-error The Node scenario driver is plain JavaScript.
  const { locate } = await import("../../e2e/drive-actions.mjs");
  const page = {
    getByRole: (role: "separator", options: { name: string; exact: boolean }) => {
      const nodes = screen.queryAllByRole(role, options);
      return Object.assign(nodes, {
        and: (others: Element[]) => nodes.filter((node) => others.includes(node)),
      });
    },
    locator: (selector: string) => Array.from(document.querySelectorAll(selector)),
  };
  const layouts = ["WidePanes", "ClassicPanes", "InlineTreeAndGrid"] as const;
  function expectLayout(active: (typeof layouts)[number]) {
    for (const layout of layouts) {
      const feature = map.features[`${layout}.separator.트리 너비 조절`];
      expect(locate(page, feature.selector), layout).toHaveLength(layout === active ? 1 : 0);
    }
  }

  render(<Layout />);
  try {
    expectLayout("WidePanes");
    act(() => useViewPrefs.getState().setClassicSplit(true));
    expectLayout("ClassicPanes");
    act(() => useAppStore.getState().navigate({ runId: "r1", collection: "process" }));
    expectLayout("InlineTreeAndGrid");
  } finally {
    act(() => useViewPrefs.getState().setClassicSplit(false));
  }
});
