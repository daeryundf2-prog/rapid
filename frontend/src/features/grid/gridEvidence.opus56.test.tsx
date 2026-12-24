// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { act, cleanup, configure, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetArtifactCountsCache } from "../../api/collections";
import { rowScopeLabel, runVerdict } from "../../commands/verdict";
import type { GridRow } from "../../contracts/collection";
import { resetAppStore, useAppStore } from "../../state/store";
import { useFilterStore } from "../filters/filterStore";
import { setCatalog } from "../flags/catalog";
import { FALLBACK_CATALOG } from "../flags/fallbackCatalog";
import { buildSelectionCsv } from "../review/csv";
import { useGridLocalStore } from "./adapter";
import { columnNoteScope } from "./ColumnNote";
import { collectionDef } from "./columns";
import { artifactsCollection, kindColumn } from "./columns/artifacts";
import { filesCollection } from "./columns/files";
import { DataGrid } from "./DataGrid";
import { type GridCommandHost, runExtractRows } from "./gridCommands";
import { displayText } from "./gridUtils";
import { reviewTargetOf } from "./reviewActions";
import {
  fileCandidates,
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "./testSupport";
import type { ColumnSpec } from "./types";

configure({ asyncUtilTimeout: 5000 });

const verdict = vi.hoisted(() => ({ calls: [] as unknown[][] }));
vi.mock("../../commands/verdict", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../commands/verdict")>();
  return {
    ...actual,
    runVerdict: vi.fn(async (...args: Parameters<typeof actual.runVerdict>) => {
      verdict.calls.push(args);
      return actual.runVerdict(...args);
    }),
  };
});

let restoreLayout: () => void;
beforeEach(() => {
  resetAppStore({ route: { runId: "run-1", collection: "files" }, timezone: "Asia/Seoul" });
  resetGridStore();
  resetArtifactCountsCache();
  setCatalog(FALLBACK_CATALOG);
  window.localStorage.clear();
  verdict.calls.length = 0;
  restoreLayout = mockLayout();
});
afterEach(() => {
  cleanup();
  setCatalog(null);
  useFilterStore.getState().clearFilters();
  restoreLayout();
  vi.unstubAllGlobals();
});

const gridRows = () => screen.queryAllByRole("row").filter((r) => r.hasAttribute("data-index"));

function artifact(type: string, details: Record<string, unknown>): GridRow {
  return artifactsCollection.mapRow(
    { artifact_type: type, path: "C:/evidence/source", details, record_index: 0, _kind: "k", _index: 0 },
    0,
    { ref: { id: "artifacts", kind: "k" } },
  );
}

function columnOf(type: string, key: string): ColumnSpec {
  const columns = artifactsCollection.columnsFor?.({ id: "artifacts", kind: "k" }, [type]) ?? [];
  const found = columns.find((column) => column.id === `d:${key}`);
  if (!found) throw new Error(`no column ${key} for ${type}`);
  return found;
}

function csvCells(rows: GridRow[], columns: ColumnSpec[]): Record<string, string> {
  const [header = "", line = ""] = buildSelectionCsv(rows, columns, null)
    .replace(/^\uFEFF/, "")
    .split("\r\n");
  const values = line.split(",");
  return Object.fromEntries(header.split(",").map((name, i) => [name, values[i] ?? ""]));
}

describe("a wall clock whose zone the source never recorded is not shifted", () => {
  const cases: [string, string, Record<string, unknown>][] = [
    [
      "registry-network-profile",
      "last_connected_at",
      {
        first_connected_at: "2026-10-01T09:00:00",
        last_connected_at: "2026-10-05T14:00:00",
        timestamp: "2026-10-05T14:00:00",
        timestamp_timezone: "local-unknown",
      },
    ],
    [
      "registry-network-profile",
      "first_connected_at",
      {
        first_connected_at: "2026-10-05T14:00:00",
        last_connected_at: "2026-10-06T10:00:00",
        timestamp: "2026-10-06T10:00:00",
        timestamp_timezone: "local-unknown",
      },
    ],
    [
      "usb-setupapi-device",
      "first_install_at",
      { first_install_at: "2026-10-05T14:00:00", timestamp: "2026-10-05T14:00:00" },
    ],
    ["task-scheduler-task", "registration_date", { registration_date: "2026-10-05T14:00:00" }],
    [
      "av-detection-log",
      "detected_at",
      {
        detected_at: "2026-10-05T14:00:00",
        timestamp: "2026-10-05T14:00:00",
        timestamp_timezone: "local-unknown",
      },
    ],
    ["calendar-event", "start", { start: "2026-10-05T14:00:00", timezone_status: "floating" }],
  ];
  it.each(cases)("%s %s", (type, key, details) => {
    const row = artifact(type, details);
    const column = columnOf(type, key);
    expect(displayText(column, row)).toBe("2026-10-05 14:00:00 현지(미확정)");
    expect(column.exportFormat?.(row)).toBe("2026-10-05 14:00:00 (현지 시각·시간대 미확정)");
  });

  it("a value that names UTC still converts, and an all-day date gains no clock", () => {
    const usb = artifact("windows-usb-device", { first_install_at: "2026-10-05T14:00:00+00:00" });
    expect(displayText(columnOf("windows-usb-device", "first_install_at"), usb)).toBe(
      "2026-10-05 23:00:00 KST",
    );
    const sql = artifact("av-detection-log", {
      detected_at: "2026-10-05T14:00:00",
      timestamp: "2026-10-05T14:00:00",
      timestamp_timezone: "UTC",
    });
    expect(displayText(columnOf("av-detection-log", "detected_at"), sql)).toBe("2026-10-05 23:00:00 KST");
    const day = artifact("calendar-event", { start: "2026-10-05", timezone_status: "all-day" });
    expect(displayText(columnOf("calendar-event", "start"), day)).toBe("2026-10-05");
  });

  it("the verdict scope names the same clock the row shows", () => {
    const row = artifact("av-detection-log", {
      detected_at: "2026-10-05T14:00:00",
      timestamp: "2026-10-05T14:00:00",
      timestamp_timezone: "local-unknown",
    });
    expect(rowScopeLabel(row, "Asia/Seoul")).toBe("14:00:00 행");
  });
});

describe("selection CSV keeps what the screen shows", () => {
  it("a family column named like a fixed column is exported, not dropped", () => {
    const row = artifact("crypto-wallet-presence", { wallet_path: "C:/Users/a/wallet.dat" });
    const cells = csvCells([row], [columnOf("crypto-wallet-presence", "wallet_path")]);
    expect(cells["위치 (화면 열)"]).toBe("C:/Users/a/wallet.dat");
    expect(cells.위치).toBe("없음");
  });

  it("a long value is written whole, a size with its exact byte count", () => {
    const text = `powershell ${"A".repeat(500)} -tail`;
    const row = artifact("x", { command_line: text, source_size: 1_258_291 });
    const command = kindColumn({ header: "명령", keys: ["command_line"] });
    const size = kindColumn({ header: "크기", keys: ["source_size"], bytes: true });
    expect(displayText(command, row).endsWith("…")).toBe(true);
    const cells = csvCells([row], [command, size]);
    expect(cells.명령).toBe(text);
    expect(cells.크기).toBe("1.2 MB (1258291 B)");
  });

  it("an acquisition-copy time says so, and NTFS times keep their fraction digits", () => {
    const row = filesCollection.mapRow(
      {
        path: "C:/evidence/a.txt",
        modified_at: "2026-11-26T07:35:56Z",
        modified_at_origin: "acquisition-copy",
        ntfs: { created_at: "2026-11-26T07:35:56.1234567Z" },
      },
      0,
      { ref: { id: "files" } },
    );
    const columns = filesCollection.columns.filter((c) => c.id === "timestamp" || c.id === "ntfsCreated");
    const cells = csvCells([row], columns);
    expect(cells.수정).toContain("취득 사본의 시각 — 원본 시각 아님");
    expect(cells["NTFS 생성"]).toContain("16:35:56.1234567");
  });
});

describe("ranges and scopes act on the rows they name", () => {
  it("a filtered indicator row keeps the address of its own record", () => {
    const row = collectionDef("indicators").mapRow({ type: "ip", value: "10.0.0.9", record_index: 812 }, 1, {
      ref: { id: "indicators" },
    });
    expect(row.ref.locator).toBe("/indicators/812");
    expect(reviewTargetOf(row)).toEqual({ collection: "indicators", locator: "/indicators/812" });
  });

  it("an analysis sub-view gets its own evidence columns through the grid's collection", () => {
    const columns = collectionDef("analysis").columnsFor?.(
      { id: "analysis", kind: "ntfs-meta", analysisId: "a1" },
      undefined,
      { columnFilters: [{ col: "f:source", op: ":", value: "timestamp-mismatch" }] },
    );
    expect(columns?.map((column) => column.id)).toEqual(
      expect.arrayContaining(["d:si_created_at", "d:fn_created_at"]),
    );
  });

  it("Shift-click over unloaded pages selects the whole span once the pages arrive", async () => {
    const files = filesHandler(1000);
    let release!: () => void;
    const middle = new Promise<void>((resolve) => {
      release = resolve;
    });
    installFetch({
      "/files": async (url, init) => {
        const offset = Number(url.searchParams.get("offset"));
        if (offset === 250 || offset === 500) await middle;
        return files(url, init);
      },
    });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(gridRows().length).toBeGreaterThan(0));
    fireEvent.mouseDown(gridRows()[0] as HTMLElement, { button: 0 });
    fireEvent.keyDown(gridRows()[0] as HTMLElement, { key: "End" });
    const last = await waitFor(() => {
      const row = document.querySelector<HTMLElement>('[data-index="999"][data-row-key]');
      if (!row) throw new Error("the last page is not loaded yet");
      return row;
    });
    fireEvent.mouseDown(last, { button: 0, shiftKey: true });
    expect(useGridLocalStore.getState().selectedKeys.size).toBeLessThan(1000);
    await act(async () => release());
    await waitFor(() => expect(useGridLocalStore.getState().selectedKeys.size).toBe(1000));
  });

  it("the row menu's verdict gets the whole selection, not only the rows a filter left loaded", async () => {
    installFetch({ "/files": filesHandler(6) });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(gridRows().length).toBe(6));
    const keys = gridRows()
      .slice(0, 3)
      .map((row) => row.dataset.rowKey as string);
    act(() => useGridLocalStore.getState().select(keys));
    act(() => useFilterStore.getState().patchFilters({ columns: [{ col: "size", op: "<", value: "1000" }] }));
    await waitFor(() => expect(gridRows().length).toBe(1));
    const command = useGridLocalStore.getState().commands.get("grid.row.relevant");
    await act(async () => {
      await command?.run({
        runId: "run-1",
        collection: "files",
        selectedRowKeys: keys,
        focusedRowKey: null,
        viewerHasTarget: false,
        runIsActive: false,
      });
    });
    expect(vi.mocked(runVerdict)).toHaveBeenCalled();
    const sent = verdict.calls.at(-1)?.[2] as { ctx: { selectedRowKeys: string[] } } | undefined;
    expect(sent?.ctx.selectedRowKeys).toEqual(keys);
  });

  it("a deep link into a list of several kinds focuses the linked kind's record", async () => {
    const ref = { collection: "artifacts", kind: "media-image", locator: "/artifacts/0" } as const;
    useGridLocalStore.setState((s) => ({
      route: { ...s.route, collection: { id: "artifacts" }, rowRef: ref },
    }));
    const kinds: Record<string, unknown> = {
      email: {
        total: 1,
        artifacts: [{ record_index: 0, artifact_type: "email-message", path: "D:/e/inbox.mbox" }],
      },
      "media-image": {
        total: 1,
        artifacts: [{ record_index: 0, artifact_type: "media-image", path: "D:/e/photo.jpg" }],
      },
    };
    installFetch({
      "/artifacts": (url) => {
        const kind = url.searchParams.get("kind");
        return jsonResponse({ artifacts: kind ? { [kind]: kinds[kind] } : kinds });
      },
    });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(gridRows().length).toBe(2));
    await waitFor(() =>
      expect(gridRows().find((row) => row.tabIndex === 0)?.dataset.rowKey).toBe(
        "artifacts:media-image:/artifacts/0",
      ),
    );
    expect(useGridLocalStore.getState().focusedRow?.sourcePath).toBe("D:/e/photo.jpg");
  });
});

describe("extraction and notes say what they cover", () => {
  const extract = {
    name: "extract-1",
    download_url: "/api/runs/run-1/extract/extract-1/file",
    summary: { selected_count: 1, extracted_count: 1, skipped_count: 0 },
    skipped: [],
  };

  it("names the selected rows it left out for want of a source path", async () => {
    installFetch({ "/extract": () => jsonResponse(extract) });
    const toast = vi.fn();
    const host = { runId: "run-1", toast, showExtract: vi.fn() } as unknown as GridCommandHost;
    const rows = fileCandidates(0, 3).map((raw, i) =>
      filesCollection.mapRow(i === 0 ? raw : { ...raw, path: "" }, i, { ref: { id: "files" } }),
    );
    expect(await runExtractRows(host, rows)).toBe(true);
    expect(toast).toHaveBeenCalledWith("원본 경로가 없는 2행은 추출하지 않았습니다.", "info");
  });

  it("another run never shows the previous run's extract ZIP", async () => {
    installFetch({ "/extract": () => jsonResponse(extract), "/files": filesHandler(3) });
    renderWithClient(<DataGrid />);
    await waitFor(() => expect(gridRows().length).toBe(3));
    const command = useGridLocalStore.getState().commands.get("grid.row.extract");
    await act(async () => {
      await command?.run({
        runId: "run-1",
        collection: "files",
        selectedRowKeys: [],
        focusedRowKey: null,
        viewerHasTarget: false,
        runIsActive: false,
      });
    });
    expect(await screen.findByRole("button", { name: "ZIP 내려받기" })).toBeTruthy();
    act(() => useGridLocalStore.getState().setRoute({ runId: "run-2" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "ZIP 내려받기" })).toBeNull());
  });

  it("a uniform-column note over a list of unknown length never claims the whole list", () => {
    expect(columnNoteScope(250, null)).toBe("불러온 250행 기준");
    expect(columnNoteScope(250, 250)).toBe("250행 전체 기준");
    expect(useAppStore.getState().timezone).toBe("Asia/Seoul");
  });
});
