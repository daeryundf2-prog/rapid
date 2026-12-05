import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DEFAULT_SEARCH_OPTIONS } from "../api/keywordPacks";
import type { GridRow } from "../contracts/collection";
import type { ViewerMode } from "../contracts/viewer";
import { useSearchState } from "../features/case/searchState";
import { useGridLocalStore } from "../features/grid/adapter";
import { buildViewerTarget } from "../features/grid/gridCommands";
import { parseHash } from "../router";
import { resetAppStore, useAppStore } from "../state/store";
import { connectGridToShell, searchSpec } from "./gridBridge";

const s = () => useAppStore.getState();

function row(locator: string): GridRow {
  return {
    rowKey: `files:${locator}`,
    ref: { collection: "files", locator },
    title: locator,
    sourcePath: `C:/e${locator}`,
    timestamp: null,
    artifactType: null,
    provider: null,
    sha256: null,
    reviewStatus: null,
    tags: [],
    fields: {},
  };
}

function publish(r: GridRow, selected = false, mode?: ViewerMode) {
  useGridLocalStore.getState().publishFocusedRow(r, buildViewerTarget("r1", r, mode), selected);
}

let off: () => void;

beforeEach(() => {
  window.history.replaceState(null, "", "/v2/");
  resetAppStore({ route: { runId: null, collection: null } });
  useGridLocalStore.getState().publishFocusedRow(null, null);
  off = connectGridToShell();
});

afterEach(() => off());

describe("gridBridge automatic first row", () => {
  it("loads the first row into the viewer without writing row=", () => {
    s().navigate({ runId: "r1", collection: "files" });
    publish(row("/candidates/0"));
    expect(s().viewerTarget?.ref.locator).toBe("/candidates/0");
    expect(s().viewerRow?.rowKey).toBe("files:/candidates/0");
    expect(window.location.hash).toBe("#/case/r1/explore/files");
  });

  it("a click on the auto-focused first row is a user action: row= is written", () => {
    s().navigate({ runId: "r1", collection: "files" });
    const first = row("/candidates/0");
    publish(first);
    expect(window.location.hash).toBe("#/case/r1/explore/files");
    const main = document.createElement("main");
    main.id = "main";
    const rowEl = document.createElement("div");
    main.appendChild(rowEl);
    document.body.appendChild(main);
    rowEl.dispatchEvent(new Event("pointerdown", { bubbles: true }));
    publish(first); // the grid republishes the same row on mousedown
    expect(parseHash(window.location.hash).row).toEqual({ collection: "files", locator: "/candidates/0" });
    main.remove();
  });

  it("does not let row 0 clobber a pending deep link, then accepts the restored row", () => {
    window.history.replaceState(
      null,
      "",
      "/v2/#/case/r1/explore/files?row=files%7C%7C%2Fcandidates%2F9%7C&mode=meta",
    );
    s().syncRouteFromLocation(parseHash(window.location.hash));
    publish(row("/candidates/0"));
    expect(s().viewerTarget?.ref.locator).toBe("/candidates/9");
    publish(row("/candidates/9"));
    expect(s().viewerTarget?.sourcePath).toBe("C:/e/candidates/9");
    expect(parseHash(window.location.hash)).toMatchObject({
      mode: "meta",
      row: { locator: "/candidates/9" },
    });
  });

  it.each([
    { scenario: "the saved build at the same locator", locator: "/candidates/0", saved: "a".repeat(16) },
    { scenario: "the saved build at a different locator", locator: "/candidates/9", saved: "a".repeat(16) },
    { scenario: "a legacy link without a build", locator: "/candidates/0", saved: undefined },
  ])(
    "preserves $scenario on auto-focus, but writes an explicit Hex open outside #main",
    ({ locator, saved }) => {
      const ref = { collection: "docs", source: "docs", locator } as const;
      const replacement = "b".repeat(16);
      s().navigate({ runId: "r1", collection: "search", row: ref, indexBuildId: saved });
      const selectedRef = { ...ref, locator: "/candidates/0" };
      const other = { ...row(selectedRef.locator), ref: selectedRef, indexBuildId: replacement };

      publish(other);
      expect(s().viewerTarget?.ref).toEqual(ref);
      expect(s().viewerTarget?.indexBuildId).toBe(saved);
      expect(s().viewerRow).toBeNull();
      expect(parseHash(window.location.hash).row).toEqual(ref);
      expect(parseHash(window.location.hash).indexBuildId).toBe(saved);

      publish(other, true, "hex");
      expect(s().viewerTarget).toMatchObject({
        ref: selectedRef,
        indexBuildId: replacement,
        preferredMode: "hex",
      });
      expect(s().viewerRow).toEqual(other);
      expect(parseHash(window.location.hash)).toMatchObject({ row: selectedRef, indexBuildId: replacement });

      publish({ ...other, indexBuildId: "c".repeat(16) });
      expect(s().viewerTarget?.indexBuildId).toBe(replacement);
      expect(parseHash(window.location.hash).indexBuildId).toBe(replacement);
      s().openCollection("search", { q: "invoice" });
      expect(parseHash(window.location.hash).indexBuildId).toBe(replacement);
    },
  );

  it("keeps the viewer's new routed row when the grid refreshes its previously selected row", () => {
    s().navigate({ runId: "r1", collection: "files" });
    const first = row("/candidates/0");
    const second = row("/candidates/1");
    const main = document.createElement("main");
    main.id = "main";
    document.body.appendChild(main);
    try {
      main.dispatchEvent(new Event("pointerdown", { bubbles: true }));
      publish(second);
      expect(parseHash(window.location.hash).row).toEqual(second.ref);

      s().setViewerTarget({ runId: "r1", ref: first.ref, sourcePath: first.sourcePath });
      publish({ ...second, title: "Updated row" });

      expect(s().viewerTarget?.sourcePath).toBe(first.sourcePath);
      expect(parseHash(window.location.hash).row).toEqual(first.ref);
      main.dispatchEvent(new Event("pointerdown", { bubbles: true }));
      publish(second);
      expect(parseHash(window.location.hash).row).toEqual(second.ref);
    } finally {
      main.remove();
    }
  });
});

describe("gridBridge server sort and promoted columns", () => {
  it("grid sort / cols go to the URL and URL sort / cols come back to the grid", () => {
    s().navigate({ runId: "r1", collection: "artifacts", kind: "windows-prefetch" });
    useGridLocalStore.getState().setRoute({
      sort: { key: "details.run_count", order: "desc" },
      cols: ["details.run_count"],
    });
    expect(window.location.hash).toBe(
      "#/case/r1/explore/artifacts/windows-prefetch?sort=details.run_count:desc&cols=details.run_count",
    );
    s().navigate(parseHash("#/case/r1/explore/artifacts/windows-prefetch?sort=timestamp:asc"));
    expect(useGridLocalStore.getState().route.sort).toEqual({ key: "timestamp", order: "asc" });
    expect(useGridLocalStore.getState().route.cols).toBeUndefined();
    // Opening another kind drops both.
    s().openCollection("artifacts", { kind: "eventlog" });
    expect(useGridLocalStore.getState().route.sort).toBeUndefined();
  });
});

describe("viewer only where a viewer is mounted (review B2-2)", () => {
  it("Enter on a 보고 row neither focuses a viewer nor arms the drawer overlay", () => {
    s().navigate({ runId: "r1", collection: "outputs" });
    s().setViewerIsDrawer(true);
    useGridLocalStore.getState().requestViewerFocus();
    expect(s().viewerDrawerOpen).toBe(false);
  });

  it("Enter on a 탐색 row in drawer layout opens the drawer", () => {
    s().navigate({ runId: "r1", collection: "files" });
    s().setViewerIsDrawer(true);
    useGridLocalStore.getState().requestViewerFocus();
    expect(s().viewerDrawerOpen).toBe(true);
  });
});

describe("검토 리뷰 상태 keeps the other filters (review B2-5)", () => {
  it("changing the status patches the route instead of opening a clean one", () => {
    s().navigate({
      runId: "r1",
      collection: "review",
      tags: ["중요"],
      from: "2026-01-01T00:00",
      types: ["x"],
    });
    useGridLocalStore.getState().setRoute({ collection: { id: "review", status: "relevant" } });
    expect(s().route.status).toBe("relevant");
    expect(s().route.tags).toEqual(["중요"]);
    expect(s().route.from).toBe("2026-01-01T00:00");
    expect(s().route.types).toEqual(["x"]);
  });
});

describe("searchSpec (routed keywords + options)", () => {
  const setOptions = (patch: Partial<typeof DEFAULT_SEARCH_OPTIONS>) =>
    useSearchState.setState({ options: { ...DEFAULT_SEARCH_OPTIONS, ...patch } });

  afterEach(() => useSearchState.setState({ keywords: [], options: DEFAULT_SEARCH_OPTIONS }));

  it("splits keywords on commas for the word modes", () => {
    setOptions({ mode: "exact" });
    expect(searchSpec("alpha,beta gamma")?.keywords).toEqual(["alpha", "beta", "gamma"]);
  });

  it("keeps a regex pattern whole: its commas belong to the pattern", () => {
    setOptions({ mode: "regex" });
    expect(searchSpec("a{2,4}")?.keywords).toEqual(["a{2,4}"]);
  });

  it("carries the fuzzy edit distance the analyst picked", () => {
    setOptions({ mode: "fuzzy", fuzzyDistance: 2 });
    expect(searchSpec("chrome")?.fuzzyDistance).toBe(2);
    setOptions({ mode: "exact", fuzzyDistance: 2 });
    expect(searchSpec("chrome")?.fuzzyDistance).toBeUndefined();
  });
});
