import { describe, expect, it } from "vitest";
import { summarizeArtifact } from "./index";

describe("항목 names the thing, not the database it was found in", () => {
  it("a search by its term", () => {
    const row = { term: "how to leak a secret", title: "" };
    expect(summarizeArtifact("browser-search", row, "C:/x/History").title).toBe("how to leak a secret");
  });

  it("a deleted file by its own name, and by the $I name when the record has none", () => {
    const path = "C:/$Recycle.Bin/S-1/$IKXD1U3.jpg";
    const original_path = "C:\\Users\\kim\\Chrysanthemum.jpg";
    expect(summarizeArtifact("recycle-bin-entry", { original_path }, path)).toEqual({
      title: "Chrysanthemum.jpg",
      detail: original_path,
    });
    expect(summarizeArtifact("recycle-bin-entry", {}, path).title).toBe("$IKXD1U3.jpg");
  });

  it("pictures of a thumbnail cache apart from each other", () => {
    const name = (type: string, details: Record<string, unknown>) =>
      summarizeArtifact(type, { cache_name: "thumbcache_256.db", ...details }, "C:/x/thumbcache_256.db")
        .title;
    expect(
      name("thumbnail-cache-media-candidate", { media_index: 0, media_type: "png", length: 43232 }),
    ).toBe("그림 1 (PNG, 42 KB) · thumbcache_256.db");
    expect(
      name("thumbcache-entry", { thumbnail_cache_id: "903a", data_format: "png", data_size: 43232 }),
    ).toBe("그림 903a (PNG, 42 KB) · thumbcache_256.db");
    expect(
      name("thumbcache-entry", { thumbnail_cache_id: "0924", decode_status: "no-data", data_size: 0 }),
    ).toBe("그림 없음 0924 · thumbcache_256.db");
    expect(name("thumbcache-entry", { entry_index: 4, decode_status: "signature-mismatch" })).toBe(
      "그림으로 읽지 못함 항목 5 · thumbcache_256.db",
    );
  });
});
