import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { connectViewerToShell } from "../app/viewerBridge";
import type { ViewerTarget } from "../contracts/viewer";
import { resetCaseDbHandles } from "../features/grid/reviewActions";
import { listRow } from "../features/review/listedRow.testSupport";
import { resetRowSources } from "../features/review/rowSource";
import {
  getViewerRouteMode,
  getViewerTarget,
  resetViewerAdapter,
  setViewerRouteMode,
  setViewerTarget,
} from "../features/viewer/adapter";
import { targetAsGridRow } from "../features/viewer/reviewTarget";
import { parseHash } from "../router";
import { dispatchShortcut } from "../shortcuts";
import { resetAppStore, useAppStore } from "../state/store";
import { caseCommands, NO_RUN_REASON, ROWS_FOR_SOURCE_INTAKE_REASON } from "./builtin";
import { registerCommands, resetCommandRegistry, runCommand } from "./registry";
import { reviewCommands } from "./review";
import { NO_LIST_REASON } from "./verdict";

const s = () => useAppStore.getState();
const target = (locator: string): ViewerTarget => ({
  ref: { collection: "files", locator },
  runId: "r1",
  sourcePath: `C:/e/dir/file${locator.slice(-1)}.txt`,
});

let posts: Array<{ url: string; body: unknown }>;

beforeEach(() => {
  resetCommandRegistry();
  resetViewerAdapter();
  window.history.replaceState(null, "", "/v2/");
  resetAppStore({ route: { runId: null, collection: null } });
  posts = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      posts.push({ url: String(url), body: init?.body ? JSON.parse(String(init.body)) : null });
      const payload = String(url).includes("/case-db/ensure")
        ? { database: "D:/out/rapidtriage-case.db", case_id: "run-out" }
        : { ok: true };
      return new Response(JSON.stringify(payload), { headers: { "content-type": "application/json" } });
    }),
  );
  registerCommands([...reviewCommands(null), ...caseCommands({ invalidateQueries: vi.fn() } as never)]);
});

afterEach(() => {
  resetRowSources();
  resetCommandRegistry();
  vi.unstubAllGlobals();
  resetCaseDbHandles();
});

describe("review keys", () => {
  it("explain why they cannot run", async () => {
    expect(await runCommand("review.mark.relevant")).toEqual({ ok: false, reason: NO_RUN_REASON });
    s().navigate({ runId: "r1", collection: "files" });
    expect(await runCommand("review.priority.3")).toEqual({ ok: false, reason: NO_LIST_REASON });
  });

  it("R marks the context row through the shared bookmark/review implementation", async () => {
    s().navigate({ runId: "r1", collection: "files" });
    listRow(targetAsGridRow(target("/candidates/1")));
    const row = document.createElement("div");
    row.setAttribute("role", "row");
    document.body.append(row);
    const event = new KeyboardEvent("keydown", { key: "r", bubbles: true, cancelable: true });
    Object.defineProperty(event, "target", { value: row });
    expect(dispatchShortcut(event)).toBe(true);
    await vi.waitFor(() => expect(posts).toHaveLength(2));
    expect(posts.map((p) => p.url)).toEqual(["/api/runs/r1/case-db/ensure", "/api/case-db/review-batch"]);
    expect(posts[1]?.body).toMatchObject({
      case_id: "run-out",
      run_id: "r1",
      status: "relevant",
      targets: [{ collection: "files", locator: "/candidates/1" }],
    });
    row.remove();
  });

  it("Shift+R marks 보고서 포함, the status every report export needs", async () => {
    s().navigate({ runId: "r1", collection: "files" });
    listRow(targetAsGridRow(target("/candidates/3")));
    const row = document.createElement("div");
    row.setAttribute("role", "row");
    document.body.append(row);
    const event = new KeyboardEvent("keydown", { key: "R", shiftKey: true, bubbles: true, cancelable: true });
    Object.defineProperty(event, "target", { value: row });
    expect(dispatchShortcut(event)).toBe(true);
    await vi.waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]?.body).toMatchObject({
      run_id: "r1",
      include_in_report: true,
      targets: [{ collection: "files", locator: "/candidates/3" }],
    });
    row.remove();
  });
});

describe("navigate.rows-for-source", () => {
  it("filters the current collection by the viewer row's source path", async () => {
    s().navigate({ runId: "r1", collection: "timeline" });
    s().setViewerTarget(target("/candidates/4"));
    expect(await runCommand("navigate.rows-for-source")).toEqual({ ok: true });
    expect(s().route).toMatchObject({ collection: "timeline", q: "C:/e/dir/file4.txt" });
    // Already filtered to this source: running it again would change nothing, so it says so.
    expect(await runCommand("navigate.rows-for-source")).toEqual({
      ok: false,
      reason: "이미 이 원본에서 나온 행만 표시하고 있습니다",
    });
    s().openCollection("outputs");
    await runCommand("navigate.rows-for-source");
    expect(s().route.collection).toBe("files");
  });

  it("is disabled with a reason on the intake dashboard (no row list), even with a leftover target", async () => {
    s().navigate({ runId: "r1", collection: "intake" });
    s().setViewerTarget(target("/candidates/4"));
    expect(await runCommand("navigate.rows-for-source")).toEqual({
      ok: false,
      reason: ROWS_FOR_SOURCE_INTAKE_REASON,
    });
    expect(s().route.collection).toBe("intake");
  });
});

describe("navigate.records-of-file", () => {
  it.each([
    ["C:/e/Logs/System.evtx", "eventlog"],
    ["C:/e/Recent/DemGun.lnk", "recent-files"],
    ["C:/e/Prefetch/CMD.EXE-1.pf", "windows-prefetch"],
    ["C:/e/config/SOFTWARE", "windows-registry"],
    ["C:/e/a.exe", null],
  ])("opens the records read out of %s", async (sourcePath, kind) => {
    s().navigate({ runId: "r1", collection: "files" });
    s().setViewerTarget({ ...target("/candidates/4"), sourcePath });
    expect(await runCommand("navigate.records-of-file")).toEqual(
      kind ? { ok: true } : { ok: false, reason: "뽑은 기록 목록이 없는 파일입니다" },
    );
    expect(s().route).toMatchObject(
      kind ? { collection: "artifacts", kind, q: sourcePath } : { collection: "files" },
    );
  });
});

describe("viewerBridge", () => {
  it("syncs target and mode=, both ways", () => {
    s().navigate({ runId: "r1", collection: "files" });
    const off = connectViewerToShell();
    s().setViewerTarget(target("/candidates/1"));
    expect(getViewerTarget()?.ref.locator).toBe("/candidates/1");
    // Viewer tab choice → URL.
    setViewerRouteMode("hex");
    expect(parseHash(window.location.hash).mode).toBe("hex");
    // Viewer history (Alt ←) → store + URL; mode resets for the new row.
    setViewerTarget(target("/candidates/7"));
    expect(s().viewerTarget?.ref.locator).toBe("/candidates/7");
    expect(parseHash(window.location.hash).row?.locator).toBe("/candidates/7");
    expect(getViewerRouteMode()).toBeUndefined();
    off();
  });

  it("holds a URL-restored row until the grid resolves it, then restores mode=", () => {
    const off = connectViewerToShell();
    window.history.replaceState(
      null,
      "",
      "/v2/#/case/r1/files?row=files%7C%7C%2Fcandidates%2F5%7C&mode=meta",
    );
    s().syncRouteFromLocation(parseHash(window.location.hash));
    expect(s().viewerTarget?.sourcePath).toBeNull();
    expect(getViewerTarget()).toBeNull();
    s().setViewerTarget(target("/candidates/5"), { syncUrl: false });
    expect(getViewerTarget()?.sourcePath).toBe("C:/e/dir/file5.txt");
    expect(getViewerRouteMode()).toBe("meta");
    expect(parseHash(window.location.hash).mode).toBe("meta");
    off();
  });
});
