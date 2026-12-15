import { describe, expect, it } from "vitest";
import { parseHash, serializeRoute } from "../../router";
import { EMPTY_FILTERS, partitionFilters } from "./filterModel";

describe("geo= serialization symmetry and column header server promotion (review #30)", () => {
  it("omits geo= on non-artifacts collections and encodes unsafe characters in geo segments", () => {
    const filesHash = serializeRoute({
      runId: "r1",
      collection: "files",
      geo: "37.48,126.94,37.49,126.95",
    });
    expect(filesHash).not.toContain("geo=");
    expect(parseHash(filesHash).geo).toBeUndefined();

    const artifactsHash = serializeRoute({
      runId: "r1",
      collection: "artifacts",
      geo: "37.48,126.94,37.49,126.95",
    });
    expect(artifactsHash).toContain("geo=37.48,126.94,37.49,126.95");
    expect(parseHash(artifactsHash).geo).toBe("37.48,126.94,37.49,126.95");

    const unsafe = serializeRoute({
      runId: "r1",
      collection: "artifacts",
      geo: "37.48&q=evil,126.94,37.49,126.95",
    });
    expect(unsafe).not.toContain("&q=evil");
    expect(unsafe).toContain("37.48%26q%3Devil");
  });

  it("promotes cf=type: to server.artifactTypes across TYPE_SERVER_COLLECTIONS and cf=extension: on files", () => {
    const timelinePlan = partitionFilters(
      { id: "timeline" },
      { ...EMPTY_FILTERS, columns: [{ col: "type", op: ":", value: "evtx" }] },
      ["evtx-security", "browser-visit"],
    );
    expect(timelinePlan.server.artifactTypes).toEqual(["evtx-security"]);
    expect(timelinePlan.serverColumns).toHaveLength(1);
    expect(timelinePlan.clientColumns).toHaveLength(0);

    const filesExtPlan = partitionFilters(
      { id: "files" },
      { ...EMPTY_FILTERS, columns: [{ col: "extension", op: ":", value: ".PDF" }] },
    );
    expect(filesExtPlan.server.extension).toEqual(["pdf"]);
    expect(filesExtPlan.serverColumns).toHaveLength(1);
    expect(filesExtPlan.clientColumns).toHaveLength(0);
  });
});
