import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { parseHash, serializeRoute } from "../../router";
import { viewDisabledReason } from "./availability";
import { cachedPicture } from "./cachedPicture";
import { isFolded, isUnreadablePicture } from "./mediaRows";

const SHA = "a".repeat(64);
const DB = "C:/ev/thumbcache_256.db";

function entry(details: Record<string, unknown>): GridRow {
  const decoded = { decode_status: "decoded", data_offset: 80, data_size: 40, data_sha256: SHA };
  const fields = { details: { cache_family: "thumbnail", ...decoded, ...details } };
  const ref = { collection: "artifacts", kind: "windows-system", locator: "/artifacts/1" };
  return {
    rowKey: "k",
    ref,
    title: "그림 1",
    sourcePath: DB,
    artifactType: "thumbcache-entry",
    fields,
  } as unknown as GridRow;
}

describe("entries of a thumbnail cache", () => {
  it("a decoded entry is a picture at its place in the cache, however small", () => {
    const row = entry({ width: 32, height: 32 });
    expect(cachedPicture(row)?.picture).toEqual({ path: DB, offset: 80, length: 40, sha256: SHA });
    expect(isFolded(row)).toBe(false);
  });

  it.each([
    ["no-data", "그림 없음"],
    ["image-decode-failed", "그림으로 읽지 못함"],
    ["something-new", "그림으로 읽지 못함"],
  ])("an entry that was not read (%s) is never a picture", (decode_status, reason) => {
    const row = entry({ decode_status });
    expect(cachedPicture(row)).toMatchObject({ picture: null, reason });
    expect(isUnreadablePicture(row)).toBe(true);
    expect(isFolded(row)).toBe(true);
  });

  it("icons are folded, and an entry without a hash is not read", () => {
    expect(isFolded(entry({ cache_family: "icon" }))).toBe(true);
    expect(cachedPicture(entry({ data_sha256: "" }))?.picture).toBeNull();
  });

  it("their node opens as pictures; other rows of the same kind do not offer it", () => {
    const pictures = { id: "artifacts", kind: "windows-system", types: ["thumbcache-entry"] } as const;
    expect(viewDisabledReason("thumbnails", pictures)).toBeUndefined();
    expect(viewDisabledReason("thumbnails", { ...pictures, types: ["wer-report"] })).toBeTruthy();
    const route = {
      runId: "r1",
      collection: "artifacts",
      kind: "windows-system",
      types: ["thumbcache-entry"],
    };
    const columns = serializeRoute({ ...route, view: "columns" } as never);
    expect(columns).toContain("view=columns");
    expect(parseHash(columns).view).toBe("columns");
  });
});
