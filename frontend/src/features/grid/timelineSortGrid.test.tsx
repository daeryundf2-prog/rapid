// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { cleanup, configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import { installFetch, jsonResponse, mockLayout, renderWithClient, resetGridStore } from "./testSupport";

configure({ asyncUtilTimeout: 5000 });

let restoreLayout: () => void;

beforeEach(() => {
  resetGridStore();
  window.localStorage.clear();
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, collection: { id: "timeline" }, q: "", rowRef: null, sort: undefined },
  }));
  restoreLayout = mockLayout();
});

afterEach(() => {
  cleanup();
  restoreLayout();
  vi.unstubAllGlobals();
});

function timelineHandler() {
  return (url: URL) => {
    const sortKey = url.searchParams.get("sort");
    const order = url.searchParams.get("order") || "asc";
    const events = [
      {
        record_index: 0,
        timestamp: "2026-04-24T09:00:00Z",
        source: "files",
        event_type: "file-modified",
        summary: "early.txt",
        path: "C:\\synth\\early.txt",
      },
      {
        record_index: 1,
        timestamp: "2026-04-24T12:00:00Z",
        source: "files",
        event_type: "file-modified",
        summary: "late.txt",
        path: "C:\\synth\\late.txt",
      },
    ];
    const ordered = sortKey === "timestamp" && order === "desc" ? [...events].reverse() : events;
    return jsonResponse({
      events: ordered,
      pagination: { total: ordered.length, has_more: false },
      ...(sortKey ? { sort: { key: sortKey, order, status: "ready", progress: 1 } } : {}),
    });
  };
}

describe("DataGrid timeline server sort", () => {
  it("sends sort=timestamp to /timeline when clicking the timestamp header", async () => {
    const calls = installFetch({ "/timeline": timelineHandler() });
    renderWithClient(<DataGrid />);

    await waitFor(() => expect(calls.some((c) => c.url.includes("/timeline"))).toBe(true));

    const timeHeader = screen
      .getAllByRole("columnheader")
      .find((h) => within(h).queryByRole("button", { name: /^시각/ })) as HTMLElement;
    const button = within(timeHeader).getByRole("button");

    fireEvent.click(button);
    await waitFor(() =>
      expect(calls.some((c) => c.url.includes("sort=timestamp") && c.url.includes("order=asc"))).toBe(true),
    );
    expect(timeHeader.getAttribute("aria-sort")).toBe("ascending");

    fireEvent.click(button);
    await waitFor(() =>
      expect(calls.some((c) => c.url.includes("sort=timestamp") && c.url.includes("order=desc"))).toBe(true),
    );
    expect(timeHeader.getAttribute("aria-sort")).toBe("descending");
  });

  it("applies an initial route sort on timeline", async () => {
    useGridLocalStore.setState((s) => ({
      route: { ...s.route, collection: { id: "timeline" }, sort: { key: "timestamp", order: "desc" } },
    }));
    const calls = installFetch({ "/timeline": timelineHandler() });
    renderWithClient(<DataGrid />);

    await waitFor(() =>
      expect(calls.some((c) => c.url.includes("sort=timestamp") && c.url.includes("order=desc"))).toBe(true),
    );
  });
});
