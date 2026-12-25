// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAppStore } from "../../state/store";
import { filesCollection } from "./columns/files";
import { DataGrid } from "./DataGrid";
import {
  fileCandidates,
  filesHandler,
  installFetch,
  jsonResponse,
  mockGridWidth,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "./testSupport";

vi.mock("../../a11y", () => ({ announce: vi.fn() }));

let restoreLayout: () => void;
let restoreWidth: () => void;

// Data column headers only: the sticky select column (its screen-reader name may mention 판정)
// is not a data column and never takes part in the width-priority hiding.
const headers = () =>
  screen
    .getAllByRole("columnheader")
    .filter((h) => !h.classList.contains("grid-cell-select"))
    .map((h) => h.textContent ?? "");
const hasHeader = (name: string) => headers().some((text) => text.includes(name));

async function renderFiles(handler = filesHandler(20)) {
  installFetch({ "/files": handler });
  renderWithClient(<DataGrid />);
  await waitFor(() => expect(screen.getAllByRole("row").length).toBeGreaterThan(2));
}

function openColumnMenu() {
  fireEvent.click(screen.getByRole("button", { name: "열 설정" }));
  return screen.getByRole("dialog", { name: "열 설정" });
}

beforeEach(() => {
  resetGridStore();
  window.localStorage.removeItem("rapidtriage.grid.preset");
  restoreLayout = mockLayout();
  restoreWidth = () => undefined;
});
afterEach(() => {
  cleanup();
  restoreLayout();
  restoreWidth();
  vi.unstubAllGlobals();
});

describe("responsive default columns (files, 분석 기본)", () => {
  it("hides the lowest-priority columns on a narrow grid and lists them in the 열 menu", async () => {
    // A 600px grid minus the select and tool columns: NTFS 생성, 경로 and 판정 go; 이름 · 수정 · 크기 stay.
    restoreWidth = mockGridWidth(600);
    await renderFiles();
    await waitFor(() => expect(hasHeader("경로")).toBe(false));
    expect(hasHeader("이름")).toBe(true);
    expect(hasHeader("수정")).toBe(true);
    expect(hasHeader("크기")).toBe(true);
    expect(hasHeader("판정")).toBe(false);
    expect(hasHeader("NTFS 생성")).toBe(false);

    const menu = openColumnMenu();
    const pathRow = within(menu).getByTestId("grid-autohidden-path");
    expect(pathRow.textContent).toContain("폭 부족으로 숨김: 표시");
    expect((within(pathRow).getByRole("checkbox") as HTMLInputElement).checked).toBe(false);
    expect(within(menu).queryByTestId("grid-autohidden-title")).toBeNull();

    // Showing 경로 pins it: lower-priority columns make room for it instead.
    fireEvent.click(within(menu).getByRole("button", { name: "경로 표시 (폭 부족으로 숨김)" }));
    await waitFor(() => expect(hasHeader("경로")).toBe(true));
    expect(within(menu).queryByTestId("grid-autohidden-path")).toBeNull();
    expect(within(menu).getByTestId("grid-autohidden-size")).toBeTruthy();
    expect(hasHeader("크기")).toBe(false);
  });

  it("says above the rows how many columns the width hid, and shows them on one press", async () => {
    restoreWidth = mockGridWidth(600);
    await renderFiles();
    const note = await screen.findByTestId("grid-narrowed-columns");
    expect(note.textContent).toMatch(/폭이 좁아 \d+개 열 숨김/);
    fireEvent.click(within(note).getByRole("button", { name: "보이기" }));
    await waitFor(() => expect(hasHeader("경로")).toBe(true));
    expect(screen.queryByTestId("grid-narrowed-columns")).toBeNull();
  });

  it("a time in the other half of the year keeps room for its own zone name", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-25T00:00:00Z") });
    resetAppStore({ timezone: "America/New_York" });
    try {
      restoreWidth = mockGridWidth(1200);
      const july = fileCandidates(0, 2).map((c) => ({ ...c, modified_at: "2026-07-01T12:00:00Z" }));
      await renderFiles(() => jsonResponse({ candidates: july, total: 2, offset: 0, limit: 200 }));
      const head = screen.getAllByRole("columnheader").find((h) => h.textContent?.startsWith("수정"));
      expect(head?.textContent).toContain("EST");
      expect(screen.getAllByText(/2026-07-01 08:00:00 EDT/).length).toBeGreaterThan(0);
      expect(Number.parseFloat(head?.style.width ?? "0")).toBeGreaterThanOrEqual(190);
    } finally {
      vi.useRealTimers();
      resetAppStore();
    }
  });

  it("the verdict slot costs only its own width: select + 이름 · 수정 · 크기 widths keeps all three (review #99 P3)", async () => {
    // At 1280 with the viewer open the grid is ≈ 512px. Sum the three columns' own widths from the
    // collection (so a later width change elsewhere moves the bound with it) and add the 62px select
    // column: exactly that much room must keep 이름 · 수정 · 크기 and drop only 경로.
    const width = (header: string) =>
      filesCollection.columns.find((c) => typeof c.header === "string" && c.header.startsWith(header))
        ?.width ?? 0;
    restoreWidth = mockGridWidth(62 + width("이름") + width("수정") + width("크기"));
    await renderFiles();
    await waitFor(() => expect(hasHeader("경로")).toBe(false));
    for (const name of ["이름", "수정", "크기"]) expect(hasHeader(name), name).toBe(true);
  });

  it("shows every default column with values when the grid is wide enough", async () => {
    restoreWidth = mockGridWidth(1200);
    await renderFiles();
    for (const name of ["이름", "경로", "크기", "수정"]) expect(hasHeader(name)).toBe(true);
    // No loaded row carries a review mark or an NTFS time: 판정 and NTFS 생성 are held back like an
    // empty 시각 (review #9, F27) and named in the column note.
    expect(hasHeader("판정")).toBe(false);
    expect(hasHeader("NTFS 생성")).toBe(false);
    const menu = openColumnMenu();
    expect(within(menu).getByTestId("grid-column-note").textContent).toContain("NTFS 생성");
    expect(within(menu).queryByText(/폭 부족으로 숨김/)).toBeNull();
    fireEvent.click(within(menu).getByRole("button", { name: "판정 열 다시 표시 (값 없음)" }));
    await waitFor(() => expect(hasHeader("판정")).toBe(true));
  });

  it("hides 수정 when no loaded row has a time, with the same 열 menu hint", async () => {
    restoreWidth = mockGridWidth(1200);
    await renderFiles((url) => {
      const limit = Number(url.searchParams.get("limit") ?? 0);
      const candidates = fileCandidates(0, Math.min(limit, 20)).map(
        ({ modified_at: _drop, ...rest }) => rest,
      );
      return jsonResponse({ candidates, total: 20, offset: 0, limit });
    });
    await waitFor(() => expect(hasHeader("수정")).toBe(false));
    const menu = openColumnMenu();
    fireEvent.click(within(menu).getByRole("button", { name: /^수정.* 열 다시 표시 \(값 없음\)$/ }));
    await waitFor(() => expect(hasHeader("수정")).toBe(true));
  });

  it("leaves non-default presets alone", async () => {
    window.localStorage.setItem("rapidtriage.grid.preset", "source");
    restoreWidth = mockGridWidth(600);
    await renderFiles();
    expect(hasHeader("경로")).toBe(true);
    const menu = openColumnMenu();
    expect(within(menu).queryByText(/숨김: 표시/)).toBeNull();
    window.localStorage.removeItem("rapidtriage.grid.preset");
  });
});
