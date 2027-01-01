import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { summarizeArtifact } from "../grid/columns/artifactSummary";
import { effectiveView, viewDisabledReason } from "./availability";
import { cachedPicture } from "./cachedPicture";
import { isFolded, isUnreadablePicture } from "./mediaRows";
import { tileName } from "./thumbnails";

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
  it("one that was not read is not named as a picture, though its format is known", () => {
    const details = { thumbnail_cache_id: "9a", data_format: "png", data_size: 40, cache_name: "c.db" };
    const named = (decode_status: string) =>
      summarizeArtifact("thumbcache-entry", { ...details, decode_status }, DB).title;
    expect(named("decoded")).toMatch(/^그림 9a/);
    expect(named("image-decode-failed")).toMatch(/^그림으로 읽지 못함/);
    expect(tileName({ ...entry({}), sourcePath: DB })).toBe("그림 1");
  });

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
    // WHY: evidence: a type filter must not change the view on screen, so only the node of the tree asks for pictures.
    expect(effectiveView(undefined, pictures)).toBe("columns");
  });
});
