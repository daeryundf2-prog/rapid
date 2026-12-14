import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { InstalledProgramsPane } from "../installed-programs/InstalledProgramsPane";
import { UserActivityPane } from "../user-activity/UserActivityPane";
import { DerivedPane } from "./DerivedPane";
import { useDerivedStore } from "./store";

const RUN = "run-1";
const ROW_COUNT = 500;

beforeEach(() => {
  useDerivedStore.setState({ selected: null, loadMore: null, focusRows: null });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("virtual scrolling for summary tables (review #25)", () => {
  it("virtualizes DerivedTablePane rows and still mounts the End-key target row", async () => {
    const rows = Array.from({ length: ROW_COUNT }, (_, i) => ({
      value: `user-${i}@example.test`,
      normalized: `user-${i}@example.test`,
      semantic: "person",
      count: i + 1,
      families: { eventlog: i + 1 },
      kinds: ["eventlog"],
      first_seen: "2026-10-01T00:00:00Z",
      last_seen: "2026-10-02T00:00:00Z",
      examples: [],
    }));
    installFetch({
      "/derived/people": () =>
        jsonResponse({
          table: "people",
          total: ROW_COUNT,
          matched: ROW_COUNT,
          offset: 0,
          limit: ROW_COUNT,
          rows,
        }),
      "/derived": () =>
        jsonResponse({
          run_id: RUN,
          source: {
            version: "1",
            generated_at: "2026-10-02T00:00:00Z",
            coverage: "full",
          },
          tables: [
            {
              table: "people",
              rows: ROW_COUNT,
              occurrences: ROW_COUNT,
              by_kind: { eventlog: ROW_COUNT },
              capped: false,
              dropped_values: 0,
            },
          ],
        }),
    });
    useAppStore.getState().navigate({ runId: RUN, collection: "derived", kind: "people" });
    renderWithClient(<DerivedPane />);

    const grid = await screen.findByTestId("derived-grid");
    await waitFor(() => expect(grid.querySelectorAll('[role="row"]').length).toBeGreaterThan(1));
    expect(grid.querySelectorAll('[role="row"]').length).toBeLessThan(100);
    expect(grid.getAttribute("aria-rowcount")).toBe(String(ROW_COUNT + 1));

    const firstRow = grid.querySelector<HTMLElement>('[data-row-index="0"]');
    expect(firstRow).not.toBeNull();
    fireEvent.keyDown(firstRow as HTMLElement, { key: "End" });
    await waitFor(() => expect(grid.querySelector('[data-row-index="499"]')).not.toBeNull());
  });

  it("virtualizes InstalledProgramsPane rows instead of mounting all 500 rows", async () => {
    const rows = Array.from({ length: ROW_COUNT }, (_, i) => ({
      name: `Program ${i}`,
      publisher: `Vendor ${i}`,
      category: "기타",
      status: "설치됨",
      install_time: "2026-10-01T00:00:00Z",
      uninstall_time: "",
      last_run: "",
      run_count: 1,
      risk_tags: [],
      linked_trace_count: 0,
      match_basis: `basis-${i}`,
      is_system_component: false,
    }));
    installFetch({
      "/installed-programs/rows": () => jsonResponse({ run_id: RUN, total: ROW_COUNT, rows }),
      "/installed-programs": () =>
        jsonResponse({
          run_id: RUN,
          total: ROW_COUNT,
          hidden_system_component_count: 0,
          status_counts: [],
          risk_tag_counts: [],
        }),
    });
    useAppStore.getState().navigate({ runId: RUN, collection: "installed-programs" });
    renderWithClient(<InstalledProgramsPane />);

    const table = await screen.findByTestId("installed-programs-grid");
    await waitFor(() => expect(table.querySelectorAll('[role="row"]').length).toBeGreaterThan(1));
    expect(table.querySelectorAll('[role="row"]').length).toBeLessThan(100);
    expect(table.getAttribute("aria-rowcount")).toBe(String(ROW_COUNT + 1));
  });

  it("virtualizes UserActivityPane rows instead of mounting all 500 rows", async () => {
    const rows = Array.from({ length: ROW_COUNT }, (_, i) => ({
      time: `2026-10-01T00:${String(Math.floor(i / 60)).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}Z`,
      user: `analyst-${i}`,
      action: "logon",
      target: `HOST-${i}`,
      direct: true,
      basis: `basis-${i}`,
      source: "Security.evtx",
    }));
    installFetch({
      "/user-activity/rows": () => jsonResponse({ run_id: RUN, total: ROW_COUNT, rows }),
      "/user-activity": () =>
        jsonResponse({
          run_id: RUN,
          categories: [
            { id: "logon", label: "로그온", count: ROW_COUNT, direct_count: ROW_COUNT, inferred_count: 0 },
          ],
        }),
    });
    useAppStore.getState().navigate({ runId: RUN, collection: "user-activity", kind: "logon" });
    renderWithClient(<UserActivityPane />);

    const table = await screen.findByTestId("user-activity-grid");
    await waitFor(() => expect(table.querySelectorAll('[role="row"]').length).toBeGreaterThan(1));
    expect(table.querySelectorAll('[role="row"]').length).toBeLessThan(100);
    expect(table.getAttribute("aria-rowcount")).toBe(String(ROW_COUNT + 1));
  });
});
