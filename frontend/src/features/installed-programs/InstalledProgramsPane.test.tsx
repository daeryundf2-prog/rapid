// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { InstalledProgramsPane } from "./InstalledProgramsPane";

const RUN = "run-1";

// WHY: two program evidence rows and two system-component evidence rows, so the default filter must leave two (same synthetic fixture shape the removed DataGrid-based test used, now served by the new endpoints).
function allRows() {
  return [
    { name: "AnyDesk", publisher: "AnyDesk Software GmbH", is_system_component: false },
    { name: "7-Zip", publisher: "Igor Pavlov", is_system_component: false },
    { name: "Windows SDK", publisher: "Microsoft Corporation", is_system_component: true },
    { name: "Windows Update Health Tools", publisher: "Microsoft Corporation", is_system_component: true },
  ].map((details) => ({
    category: "기타",
    status: "설치됨",
    install_time: "",
    uninstall_time: "",
    last_run: "",
    run_count: 0,
    risk_tags: [],
    linked_trace_count: 0,
    match_basis: "exact-path",
    ...details,
  }));
}

function mockEndpoints() {
  return installFetch({
    "/installed-programs/rows": (url: URL) => {
      const includeSystem = url.searchParams.get("include_system") === "true";
      const rows = includeSystem ? allRows() : allRows().filter((row) => !row.is_system_component);
      return jsonResponse({ run_id: RUN, total: rows.length, rows });
    },
    "/installed-programs": (url: URL) => {
      const includeSystem = url.searchParams.get("include_system") === "true";
      const total = includeSystem ? 4 : 2;
      return jsonResponse({
        run_id: RUN,
        total,
        hidden_system_component_count: 2,
        status_counts: [],
        risk_tag_counts: [],
      });
    },
  });
}

beforeEach(() => {
  useAppStore.getState().navigate({ runId: RUN, collection: "installed-programs" });
});

afterEach(() => {
  cleanup();
});

describe("설치 프로그램 view: 시스템 구성요소 default-hide (pane -> new endpoints)", () => {
  it("hides the two system-component rows by default and shows the '숨김 · 보기' line with their count", async () => {
    mockEndpoints();
    renderWithClient(<InstalledProgramsPane />);
    await waitFor(() => {
      expect(screen.getAllByRole("row").length).toBe(3);
    });
    expect(screen.getByTestId("installed-programs-system-toggle").textContent).toBe(
      "시스템 구성요소 2개 숨김 · 보기",
    );
  });

  it("reveals every row on click and the line then reads '숨기기'", async () => {
    mockEndpoints();
    renderWithClient(<InstalledProgramsPane />);
    await waitFor(() => expect(screen.getAllByRole("row").length).toBe(3));
    fireEvent.click(screen.getByTestId("installed-programs-system-toggle"));
    await waitFor(() => expect(screen.getAllByRole("row").length).toBe(5));
    expect(screen.getByTestId("installed-programs-system-toggle").textContent).toBe("시스템 구성요소 숨기기");
  });

  it("exposes role=table and role=cell instead of interactive role=grid on the read-only summary table", async () => {
    mockEndpoints();
    renderWithClient(<InstalledProgramsPane />);
    await waitFor(() => expect(screen.getAllByRole("row").length).toBe(3));
    expect(screen.getByRole("table", { name: "설치 프로그램 표" })).toBeTruthy();
    expect(screen.queryByRole("grid")).toBeNull();
    expect(screen.getAllByRole("cell").length).toBeGreaterThan(0);
    expect(screen.queryAllByRole("gridcell")).toHaveLength(0);
  });
});
