// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetArtifactCountsCache } from "../../api/collections";
import { useFilterStore } from "../filters/filterStore";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import { installFetch, jsonResponse, mockLayout, renderWithClient, resetGridStore } from "./testSupport";

const announceMock = vi.hoisted(() => vi.fn());
vi.mock("../../a11y", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../a11y")>()),
  announce: announceMock,
}));

const KIND = "windows-installed-programs-summary";
let restoreLayout: () => void;

// WHY: two program evidence rows and two system-component rows, so the default filter must leave two.
function installedProgramsHandler() {
  const records = [
    { name: "AnyDesk", publisher: "AnyDesk Software GmbH", is_system_component: false },
    { name: "7-Zip", publisher: "Igor Pavlov", is_system_component: false },
    { name: "Windows SDK", publisher: "Microsoft Corporation", is_system_component: true },
    { name: "Windows Update Health Tools", publisher: "Microsoft Corporation", is_system_component: true },
  ].map((details, i) => ({
    artifact_type: "installed-program-summary",
    path: "C:/evidence",
    details,
    record_index: i,
  }));
  return () =>
    jsonResponse({
      artifacts: { [KIND]: { artifacts: records, total: records.length } },
    });
}

beforeEach(() => {
  resetGridStore();
  resetArtifactCountsCache();
  useFilterStore.getState().patchFilters({ types: ["installed-program-summary"], columns: [] });
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, collection: { id: "artifacts", kind: KIND }, q: "", rowRef: null },
  }));
  restoreLayout = mockLayout();
});
afterEach(() => {
  cleanup();
  restoreLayout();
  useFilterStore.getState().patchFilters({ types: [], columns: [] });
  vi.unstubAllGlobals();
  announceMock.mockReset();
});

const rows = () => screen.queryAllByRole("row").filter((r) => r.hasAttribute("data-index"));

async function renderInstalledPrograms() {
  const calls = installFetch({ "/artifacts": installedProgramsHandler() });
  const view = renderWithClient(<DataGrid />);
  await waitFor(
    () => {
      expect(rows().length).toBeGreaterThan(0);
    },
    { timeout: 4000 },
  );
  return { calls, ...view };
}

describe("설치 프로그램 view: 시스템 구성요소 default-hide (tree node -> grid)", () => {
  it("hides the two system-component rows by default and shows the '숨김 · 보기' line with their count", async () => {
    await renderInstalledPrograms();
    await waitFor(() => expect(rows()).toHaveLength(2));
    const toggle = screen.getByTestId("installed-programs-system-toggle");
    expect(toggle.textContent).toBe("시스템 구성요소 2개 숨김 · 보기");
  });

  it("reveals every row on click and the line then reads '숨기기'", async () => {
    await renderInstalledPrograms();
    await waitFor(() => expect(rows()).toHaveLength(2));
    fireEvent.click(screen.getByTestId("installed-programs-system-toggle"));
    await waitFor(() => expect(rows()).toHaveLength(4));
    expect(screen.getByTestId("installed-programs-system-toggle").textContent).toBe("시스템 구성요소 숨기기");
  });
});
