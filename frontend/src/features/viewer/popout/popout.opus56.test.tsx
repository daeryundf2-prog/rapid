import { act, cleanup } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { registerCommand, resetCommandRegistry } from "../../../commands/registry";
import type { GridRow } from "../../../contracts/collection";
import type { CommandContext } from "../../../contracts/command";
import type { ViewerTarget } from "../../../contracts/viewer";
import { parseHash } from "../../../router";
import { useAppStore } from "../../../state/store";
import { resetViewerAdapter } from "../adapter";
import { openViewerPopout, popoutHostId, resetPopoutHost } from "./host";
import { type ChannelLike, type PopoutState, setChannelFactory } from "./protocol";

const target: ViewerTarget = {
  runId: "r1",
  ref: { collection: "files", locator: "/files/1" },
  sourcePath: "C:/evidence/report.bin",
  highlight: { offset: 20, length: 30 },
};

function gridRow(over: Partial<GridRow> = {}): GridRow {
  return {
    rowKey: "files:/files/1",
    ref: target.ref,
    title: "report.bin",
    sourcePath: target.sourcePath,
    timestamp: null,
    artifactType: null,
    provider: null,
    sha256: null,
    reviewStatus: null,
    tags: [],
    fields: {},
    ...over,
  };
}

function openWindow() {
  const received: PopoutState[] = [];
  const channel: ChannelLike = {
    onmessage: null,
    postMessage: (message) => received.push(message as PopoutState),
    close: () => {},
  };
  setChannelFactory(() => channel);
  vi.stubGlobal("BroadcastChannel", class {});
  vi.spyOn(window, "open").mockReturnValue({
    closed: false,
    focus: vi.fn(),
    close: vi.fn(),
    postMessage: vi.fn(),
  } as unknown as Window);
  openViewerPopout();
  const send = (message: object) =>
    act(() => {
      channel.onmessage?.(new MessageEvent("message", { data: { ...message, host: popoutHostId() } }));
    });
  return { received, send };
}

beforeEach(() => {
  resetCommandRegistry();
  resetPopoutHost();
  resetViewerAdapter();
  window.location.hash = "#/case/r1/explore/files";
  useAppStore.getState().syncRouteFromLocation(parseHash(window.location.hash));
  useAppStore.getState().setSelectedRows([]);
});
afterEach(() => {
  cleanup();
  resetPopoutHost();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("viewer window ⇄ main window state", () => {
  it("keeps the byte range the examiner opened in the window (A15)", () => {
    const row = gridRow();
    useAppStore.getState().setViewerTarget(target, { row });
    const { received, send } = openWindow();
    send({ type: "hello" });
    const wanted = { ...target, highlight: { offset: 37, length: 1 } };
    send({ type: "history", target: wanted, row: null });
    expect(useAppStore.getState().viewerTarget?.highlight).toEqual({ offset: 37, length: 1 });
    expect(useAppStore.getState().viewerRow).toBe(row);
    act(() => useAppStore.getState().setTheme("light"));
    expect(received.at(-1)?.target?.highlight).toEqual({ offset: 37, length: 1 });
    const count = received.length;
    send({ type: "history", target: wanted, row: null });
    expect(received).toHaveLength(count);
  });

  it("sends a new byte range of the same row to the window (A15)", () => {
    useAppStore.getState().setViewerTarget(target, { row: gridRow() });
    const { received, send } = openWindow();
    send({ type: "hello" });
    act(() =>
      useAppStore
        .getState()
        .setViewerTarget({ ...target, highlight: { offset: 4096, length: 16 } }, { row: gridRow() }),
    );
    expect(received.at(-1)?.target?.highlight).toEqual({ offset: 4096, length: 16 });
  });

  it("sends the row again when only its verdict, tags or mark changed", () => {
    useAppStore.getState().setViewerTarget(target, { row: gridRow() });
    const { received, send } = openWindow();
    send({ type: "hello" });
    act(() =>
      useAppStore
        .getState()
        .setViewerTarget(target, { row: gridRow({ reviewStatus: "excluded", tags: ["북마크"] }) }),
    );
    expect(received.at(-1)?.row?.reviewStatus).toBe("excluded");
    expect(received.at(-1)?.row?.tags).toEqual(["북마크"]);
    act(() =>
      useAppStore.getState().setViewerTarget(target, {
        row: gridRow({ reviewStatus: "excluded", tags: ["북마크"], fields: { markVersion: 7 } }),
      }),
    );
    expect(received.at(-1)?.row?.fields.markVersion).toBe(7);
  });

  it("a verdict key in the window acts on the row it shows, not on the main grid's checked rows", async () => {
    useAppStore.getState().setViewerTarget(target, { row: gridRow() });
    useAppStore.getState().setSelectedRows(["files:/files/8", "files:/files/9"]);
    const contexts: CommandContext[] = [];
    registerCommand({
      id: "review.mark.excluded",
      label: "제외",
      group: "review",
      run: (ctx) => {
        contexts.push(ctx);
      },
    });
    const { send } = openWindow();
    send({ type: "command", id: "review.mark.excluded" });
    await vi.waitFor(() => expect(contexts).toHaveLength(1));
    expect(contexts[0]?.selectedRowKeys).toEqual([]);
    expect(contexts[0]?.runId).toBe("r1");
    expect(useAppStore.getState().selectedRowKeys).toHaveLength(2);
  });
});
