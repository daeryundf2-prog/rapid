import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { resetViewerAdapter, setViewerTarget } from "./adapter";
import { RecordHead, resetRecordHeadFold } from "./RecordHead";
import { recordHeadModel } from "./recordHeadModel";
import { Viewer } from "./Viewer";

beforeEach(() => {
  resetRecordHeadFold();
  resetViewerAdapter();
  window.location.hash = "#/case/r1/explore/files";
  useAppStore.setState({ route: parseHash(window.location.hash) });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("detail panel head cleanup (console gap #3)", () => {
  it("shows human one-line summary -> key time -> source in order and folds locator parts with hidden count", () => {
    const row: GridRow = {
      rowKey: "artifacts:browser:/artifacts/2",
      ref: { collection: "artifacts", kind: "browser", locator: "/artifacts/2" },
      title: "https://example.invalid/page",
      sourcePath: "C:/Users/synth/History",
      timestamp: "2026-04-01T12:34:56Z",
      artifactType: "browser-history",
      provider: "browser",
      sha256: null,
      reviewStatus: null,
      tags: [],
      fields: {
        details: {
          url: "https://example.invalid/page",
          source_table: "urls",
          source_row_id: 7,
          record_offset: 4096,
        },
      },
    };
    const target: ViewerTarget = {
      runId: "r1",
      ref: row.ref,
      sourcePath: row.sourcePath,
    };

    const model = recordHeadModel(row, row, target, "utc", true);
    render(<RecordHead model={model} target={target} row={row} onOpen={() => {}} />);

    const head = screen.getByTestId("record-head");
    const openDl = head.querySelector(":scope > .record-head-lines") as HTMLElement;
    const labels = Array.from(openDl.querySelectorAll("dt")).map((dt) => dt.textContent ?? "");
    expect(labels).toEqual(["요약", "시각", "출처"]);
    expect(screen.getByTestId("record-head-summary").textContent).toContain("https://example.invalid/page");
    expect(screen.getByTestId("record-head-source").textContent).toContain("History");
    expect(openDl.textContent).not.toContain("SQLite");
    expect(openDl.textContent).not.toContain("0x00001000");

    const fold = screen.getByTestId("record-head-more") as HTMLDetailsElement;
    expect(fold.open).toBe(false);
    expect(fold.querySelector("summary")?.textContent).toMatch(/\d+개 숨김/);
    expect(within(fold).getByTestId("record-head-locator").textContent).toContain("SQLite urls 테이블");
  });

  it("renders RecordHead for non-artifact file rows inside Viewer too", async () => {
    const fileRow: GridRow = {
      rowKey: "files:/candidates/0",
      ref: { collection: "files", locator: "/candidates/0" },
      title: "report-synth.pdf",
      sourcePath: "C:/Users/synth/Documents/report-synth.pdf",
      timestamp: "2026-05-01T08:00:00Z",
      artifactType: ".pdf",
      provider: null,
      sha256: null,
      reviewStatus: null,
      tags: [],
      fields: { size: 4096 },
    };
    const target: ViewerTarget = {
      runId: "r1",
      ref: fileRow.ref,
      sourcePath: fileRow.sourcePath,
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({}), { status: 200, headers: { "content-type": "application/json" } }),
      ),
    );
    setViewerTarget(target, fileRow);

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <Viewer />
      </QueryClientProvider>,
    );

    const head = await screen.findByTestId("record-head");
    expect(within(head).getByTestId("record-head-summary").textContent).toContain("report-synth.pdf");
    expect(within(head).getByTestId("record-head-source").textContent).toContain("report-synth.pdf");
    // WHY: the record head's 출처 line already carries the source path, so the header drops its own path line.
    expect(document.querySelector(".viewer-path")).toBeNull();
  });
});
