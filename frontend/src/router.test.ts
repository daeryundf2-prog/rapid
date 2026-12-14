import { afterEach, describe, expect, it } from "vitest";
import { authToken } from "./api/client";
import type { CollectionId } from "./contracts/collection";
import {
  COLLECTION_IDS,
  captureLaunchToken,
  collectionChanged,
  parseHash,
  type Route,
  serializeRoute,
  stripTokenFromHash,
} from "./router";

describe("parseHash / serializeRoute", () => {
  it("parses the full route shape", () => {
    const route = parseHash(
      "#/case/run-1/explore/artifacts/eventlog?q=powershell%20exe&row=artifacts%7Ceventlog%7Cartifacts_eventlog%3Arow%3A12%7C&mode=hex",
    );
    expect(route).toEqual({
      runId: "run-1",
      collection: "artifacts",
      kind: "eventlog",
      q: "powershell exe",
      row: {
        collection: "artifacts",
        kind: "eventlog",
        locator: "artifacts_eventlog:row:12",
        caseDbId: undefined,
      },
      mode: "hex",
    });
  });

  it("round-trips every collection, sub node and query", () => {
    const routes: Route[] = [
      { runId: null, collection: null },
      { runId: "r", collection: "intake" },
      { runId: "r 1/2", collection: "files", q: "a&b=c?#" },
      { runId: "r", collection: "artifacts", kind: "registry" },
      { runId: "r", collection: "review", status: "needs-review" },
      {
        runId: "r",
        collection: "timeline",
        row: { collection: "timeline", locator: "/events/278261", caseDbId: 7 },
        mode: "meta",
      },
    ];
    for (const route of routes) {
      const hash = serializeRoute(route);
      const back = parseHash(hash);
      expect(serializeRoute(back)).toBe(hash);
      expect(back.runId).toBe(route.runId);
      expect(back.collection).toBe(route.runId ? route.collection : null);
    }
  });

  it("round-trips every CollectionId and preserves user-activity kind", () => {
    const byCollection: Record<CollectionId, Route> = {
      intake: { runId: "r", collection: "intake" },
      search: { runId: "r", collection: "search", q: "needle" },
      files: { runId: "r", collection: "files" },
      docs: { runId: "r", collection: "docs" },
      artifacts: { runId: "r", collection: "artifacts", kind: "eventlog" },
      timeline: { runId: "r", collection: "timeline" },
      indicators: { runId: "r", collection: "indicators" },
      review: { runId: "r", collection: "review", status: "relevant" },
      outputs: { runId: "r", collection: "outputs" },
      analysis: { runId: "r", collection: "analysis", kind: "carve", analysisId: "job-1" },
      process: { runId: "r", collection: "process", kind: "runs" },
      derived: { runId: "r", collection: "derived", kind: "people" },
      "user-activity": { runId: "r", collection: "user-activity", kind: "document-open" },
      "installed-programs": { runId: "r", collection: "installed-programs" },
      registry: { runId: "r", collection: "registry", kind: "software" },
    };
    expect(new Set(COLLECTION_IDS)).toEqual(new Set(Object.keys(byCollection)));
    for (const [id, route] of Object.entries(byCollection)) {
      const hash = serializeRoute(route);
      const back = parseHash(hash);
      expect(back.collection, id).toBe(id);
      expect(back.kind, id).toBe(route.kind);
      expect(serializeRoute(back), id).toBe(hash);
    }
    expect(serializeRoute({ runId: "r", collection: "user-activity", kind: "web-visit" })).toBe(
      "#/case/r/explore/user-activity/web-visit",
    );
    expect(parseHash("#/case/r/explore/user-activity")).toEqual({
      runId: "r",
      collection: "user-activity",
    });
    expect(parseHash("#/case/r/user-activity/web-visit")).toEqual({
      runId: "r",
      collection: "user-activity",
      kind: "web-visit",
    });
    expect(parseHash("#/case/r/installed-programs")).toEqual({
      runId: "r",
      collection: "installed-programs",
    });
  });

  it("defaults and ignores what does not belong", () => {
    expect(parseHash("#/case/r")).toEqual({ runId: "r", collection: "intake" });
    expect(parseHash("#/case/r/bogus").collection).toBe("intake");
    expect(parseHash("#/case/r/explore/files/eventlog").kind).toBeUndefined();
    expect(parseHash("#/case/r/review/bogus").status).toBeUndefined();
    expect(parseHash("#/case/r/explore/files?mode=nope&row=").mode).toBeUndefined();
    expect(parseHash("#token=abc")).toEqual({ runId: null, collection: null });
    expect(parseHash("")).toEqual({ runId: null, collection: null });
    expect(parseHash("#/other/x")).toEqual({ runId: null, collection: null });
  });

  it("drops mode without a row and serialises an empty route to #/", () => {
    expect(serializeRoute({ runId: "r", collection: "files", mode: "hex" })).toBe("#/case/r/explore/files");
    expect(serializeRoute({ runId: null, collection: "files" })).toBe("#/");
  });

  it("detects grid-changing navigation", () => {
    const a: Route = { runId: "r", collection: "files" };
    expect(collectionChanged(a, { ...a, q: "x" })).toBe(false);
    expect(collectionChanged(a, { runId: "r", collection: "docs" })).toBe(true);
    expect(
      collectionChanged(
        { runId: "r", collection: "artifacts", kind: "a" },
        { runId: "r", collection: "artifacts", kind: "b" },
      ),
    ).toBe(true);
  });
});

describe("#token= handoff", () => {
  afterEach(() => {
    window.sessionStorage.clear();
    window.history.replaceState(null, "", "/v2/");
  });

  it("strips only the token and keeps the route", () => {
    expect(stripTokenFromHash("#token=abc")).toBe("");
    expect(stripTokenFromHash("#/case/r/explore/files?token=abc&q=x")).toBe("#/case/r/explore/files?q=x");
    expect(stripTokenFromHash("#/case/r/explore/files?token=abc")).toBe("#/case/r/explore/files");
  });

  it("stores the token and leaves the routed hash in the address bar", () => {
    window.history.replaceState(null, "", "/v2/#/case/run-9/explore/docs?token=t0k&q=x");
    expect(captureLaunchToken()).toBe(true);
    expect(authToken()).toBe("t0k");
    expect(window.location.hash).toBe("#/case/run-9/explore/docs?q=x");
    expect(parseHash(window.location.hash)).toEqual({ runId: "run-9", collection: "docs", q: "x" });
  });

  it("plain #token= launch leaves an empty hash", () => {
    window.history.replaceState(null, "", "/v2/#token=abc");
    expect(captureLaunchToken()).toBe(true);
    expect(window.location.hash).toBe("");
  });
});

describe("artifact server sort and promoted columns in the URL", () => {
  it("parses and serialises sort=<key>:<order> and cols= for one artifact kind", () => {
    const hash =
      "#/case/r1/explore/artifacts/windows-prefetch?sort=details.run_count:desc&cols=details.run_count,details.last_run_at";
    const route = parseHash(hash);
    expect(route.sort).toEqual({ key: "details.run_count", order: "desc" });
    expect(route.cols).toEqual(["details.run_count", "details.last_run_at"]);
    expect(serializeRoute(route)).toBe(hash);
    expect(parseHash(serializeRoute(route))).toEqual(route);
    expect(parseHash("#/case/r1/explore/artifacts/eventlog?sort=timestamp").sort).toEqual({
      key: "timestamp",
      order: "asc",
    });
  });

  it("ignores invalid keys/orders and other collections", () => {
    expect(parseHash("#/case/r1/explore/artifacts/eventlog?sort=title:desc").sort).toBeUndefined();
    expect(parseHash("#/case/r1/explore/artifacts/eventlog?sort=details.x:sideways").sort).toBeUndefined();
    expect(parseHash("#/case/r1/explore/artifacts?sort=timestamp:asc").sort).toBeUndefined();
    expect(parseHash("#/case/r1/explore/files?sort=timestamp:asc&cols=details.a").sort).toBeUndefined();
    expect(parseHash("#/case/r1/explore/artifacts/eventlog?cols=title,details.a,details.a").cols).toEqual([
      "details.a",
    ]);
    expect(
      serializeRoute({
        runId: "r1",
        collection: "files",
        sort: { key: "timestamp", order: "asc" },
        cols: ["details.a"],
      }),
    ).toBe("#/case/r1/explore/files");
  });

  it("sort / cols changes are not collection changes", () => {
    const a = parseHash("#/case/r1/explore/artifacts/eventlog");
    const b = parseHash("#/case/r1/explore/artifacts/eventlog?sort=timestamp:desc&cols=details.level");
    expect(collectionChanged(a, b)).toBe(false);
  });
});

describe("sort order case", () => {
  it("parses the order case-insensitively", () => {
    expect(parseHash("#/case/r1/explore/artifacts/eventlog?sort=timestamp:DESC").sort).toEqual({
      key: "timestamp",
      order: "desc",
    });
  });
});
