import { describe, expect, it } from "vitest";
import type { SourcePreview } from "../../api/viewer";
import type { ViewerMode } from "../../contracts/viewer";
import { tabModes } from "./ModeTabs";
import { naturalMode, openedPathLocator, REASONS, resolveModes } from "./modes";
import { preview, target } from "./testSupport";

function available(result: ReturnType<typeof resolveModes>): ViewerMode[] {
  return result.modes.filter((m) => m.available).map((m) => m.mode);
}

function reason(result: ReturnType<typeof resolveModes>, mode: ViewerMode): string | undefined {
  return result.modes.find((m) => m.mode === mode)?.reason;
}

describe("resolveModes: one case per preview_type", () => {
  it("text (.log) → source", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({ preview_type: "text", extension: ".log" }),
    });
    expect(result.best).toBe("source");
    expect(available(result)).toEqual(["source", "hex", "meta"]);
    expect(reason(result, "document")).toBe(REASONS.notDocument);
  });

  it("text from .pdf extraction → document", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({ preview_type: "text", extension: ".pdf" }),
    });
    expect(result.best).toBe("document");
    expect(available(result)).toEqual(["document", "hex", "meta"]);
    expect(reason(result, "source")).toBe(REASONS.documentHere);
  });

  it.each([".docx", ".hwp", ".hwpx", ".xlsx", ".cell", ".xls", ".pptx", ".show", ".ppt"])(
    "text extracted from %s opens in the document view",
    (extension) => {
      const result = resolveModes({
        target: target(),
        preview: preview({ preview_type: "text", extension }),
      });
      expect(result.best).toBe("document");
    },
  );

  it("image → image", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({ preview_type: "image", extension: ".png" }),
    });
    expect(result.best).toBe("image");
    expect(available(result)).toEqual(["image", "hex", "meta"]);
    expect(reason(result, "sqlite")).toBe(REASONS.notSqlite);
    expect(reason(result, "source")).toBe(REASONS.notText);
  });

  it("the Recycle Bin's own record of a deleted photo or document is a record, not the photo", () => {
    for (const [preview_type, extension] of [
      ["image", ".jpg"],
      ["text", ".docx"],
    ] as const) {
      const at = (name: string) =>
        resolveModes({
          target: target({ sourcePath: `C:/e/$Recycle.Bin/S-1-5-21/${name}${extension}`, record: true }),
          preview: preview({ preview_type, extension }),
        });
      expect(at("$IKXD1U3").best).toBe("record");
      expect(available(at("$IKXD1U3"))).toEqual(["record", "hex", "meta"]);
      expect(at("1234-$IKXD1U3").best).toBe("record");
      expect(at("$RKXD1U3").best).not.toBe("record");
    }
  });

  it("sqlite → sqlite", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({ preview_type: "sqlite", extension: ".db" }),
    });
    expect(result.best).toBe("sqlite");
    expect(available(result)).toEqual(["sqlite", "hex", "meta"]);
    expect(reason(result, "image")).toBe(REASONS.notImage);
  });

  it("email (.eml) → email", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({ preview_type: "email", extension: ".eml" }),
    });
    expect(result.best).toBe("email");
    expect(reason(result, "source")).toBe(REASONS.emailHere);
  });

  it("media (mp4/wav) → media", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({ preview_type: "media", extension: ".mp4" }),
    });
    expect(result.best).toBe("media");
    expect(reason(result, "email")).toBe(REASONS.notEmail);
  });

  it("a type with no view (.evtx) → what it is and why, never bytes first", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({ preview_type: "hex", extension: ".evtx" }),
    });
    expect(result.best).toBe("record");
    expect(available(result)).toEqual(["record", "hex", "meta"]);
    expect(reason(result, "media")).toBe(REASONS.notMedia);
  });

  it("pdf whose extraction failed → document (its pages still render from the bytes)", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({
        preview_type: "binary",
        extension: ".pdf",
        message: "Text extraction failed: bad xref",
      }),
    });
    expect(result.best).toBe("document");
    expect(available(result)).toEqual(["document", "hex", "meta"]);
    expect(reason(result, "source")).toBe(REASONS.documentHere);
  });

  it("docx whose extraction failed → the reason; document disabled with the API message", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({
        preview_type: "binary",
        extension: ".docx",
        message: "Text extraction failed: bad zip",
      }),
    });
    expect(result.best).toBe("record");
    expect(reason(result, "document")).toBe("Text extraction failed: bad zip");
  });

  it("plain-text kind over the server's size limit → source (read as a capped prefix)", () => {
    const result = resolveModes({
      target: target(),
      preview: preview({
        preview_type: "binary",
        extension: ".log",
        size: 30_000_000,
        message: "Text extraction failed: log file exceeds text extraction size limit",
      }),
    });
    expect(result.best).toBe("source");
    expect(available(result)).toEqual(["source", "hex", "meta"]);
  });
});

describe("naturalMode: the viewer each file type opens in", () => {
  const zipEntry = { path: "C:/evidence/a.zip::x.pdf", container_path: "C:/evidence/a.zip" };
  it.each<[string, ViewerMode, Partial<SourcePreview>]>([
    ["pdf with extracted text", "document", { preview_type: "text", extension: ".pdf" }],
    ["pdf with no text layer", "document", { preview_type: "hex", extension: ".pdf" }],
    [
      "pdf by MIME type only",
      "document",
      { preview_type: "hex", extension: "", mime_type: "application/pdf" },
    ],
    ["upper-case .PDF", "document", { preview_type: "hex", extension: ".PDF" }],
    ["empty pdf", "hex", { preview_type: "hex", extension: ".pdf", size: 0 }],
    [
      "pdf in a zip, no text (pages from the entry's bytes)",
      "document",
      { preview_type: "hex", extension: ".pdf", ...zipEntry },
    ],
    ["pdf in a zip, with text", "document", { preview_type: "text", extension: ".pdf", ...zipEntry }],
    ["png", "image", { preview_type: "image", extension: ".png" }],
    ["tiff", "image", { preview_type: "image", extension: ".tiff" }],
    ["txt", "source", { preview_type: "text", extension: ".txt" }],
    ["log", "source", { preview_type: "text", extension: ".log" }],
    ["csv", "source", { preview_type: "text", extension: ".csv" }],
    ["json", "source", { preview_type: "json", extension: ".json" }],
    ["csv over the size limit", "source", { preview_type: "binary", extension: ".csv" }],
    ["json over the size limit", "source", { preview_type: "binary", extension: ".json" }],
    [
      "log in a zip over the size limit",
      "source",
      { preview_type: "binary", extension: ".log", ...zipEntry },
    ],
    ["png in a zip", "image", { preview_type: "image", extension: ".png", ...zipEntry }],
    ["zip archive", "archive", { preview_type: "hex", extension: ".zip" }],
    ["upper-case .ZIP", "archive", { preview_type: "hex", extension: ".ZIP" }],
    ["zip inside a zip (not listed)", "hex", { preview_type: "hex", extension: ".zip", ...zipEntry }],
    ["wav", "media", { preview_type: "media", extension: ".wav" }],
    ["mp4", "media", { preview_type: "media", extension: ".mp4" }],
    ["docx with extracted text", "document", { preview_type: "text", extension: ".docx" }],
    ["xlsx whose extraction failed", "hex", { preview_type: "binary", extension: ".xlsx" }],
    ["xls with no extractable text", "hex", { preview_type: "hex", extension: ".xls" }],
    ["unknown binary", "hex", { preview_type: "hex", extension: ".bin" }],
    ["no extension", "hex", { preview_type: "binary", extension: "" }],
  ])("%s → %s", (_name, expected, overrides) => {
    expect(naturalMode(preview(overrides))).toBe(expected);
  });
});

describe("resolveModes: edge cases", () => {
  it("no target → every mode disabled", () => {
    const result = resolveModes({ target: null, preview: null });
    expect(result.best).toBeNull();
    expect(available(result)).toEqual([]);
  });

  it("row without a source file → its record and 메타", () => {
    const result = resolveModes({ target: target({ sourcePath: null }), preview: null });
    expect(result.best).toBe("record");
    expect(available(result)).toEqual(["record", "meta"]);
    expect(reason(result, "hex")).toBe(REASONS.noPath);
  });

  it("preferredMode wins when available", () => {
    const result = resolveModes({
      target: target({ preferredMode: "hex" }),
      preview: preview({ preview_type: "text", extension: ".txt" }),
    });
    expect(result.best).toBe("hex");
  });

  it("an artifact row whose source is a picture opens on the picture, 기록 one click away", () => {
    const artifact = { collection: "artifacts" as const, locator: "/artifacts/media-image/3" };
    const result = resolveModes({
      target: target({ ref: artifact, sourcePath: "C:/evidence/photo.jpg" }),
      preview: preview({ preview_type: "image", extension: ".jpg" }),
    });
    expect(result.best).toBe("image");
    expect(available(result)).toEqual(["image", "record", "hex", "meta"]);
  });

  it("the same holds for a video and a document record row", () => {
    const artifact = { collection: "artifacts" as const, locator: "/artifacts/media/1" };
    const video = resolveModes({
      target: target({ ref: artifact, sourcePath: "C:/evidence/clip.mp4" }),
      preview: preview({ preview_type: "media", extension: ".mp4" }),
    });
    expect(video.best).toBe("media");
    const document = resolveModes({
      target: target({ ref: artifact, sourcePath: "C:/evidence/report.pdf" }),
      preview: preview({ preview_type: "text", extension: ".pdf" }),
    });
    expect(document.best).toBe("document");
  });

  it("an artifact row with nothing to show opens on 기록", () => {
    const result = resolveModes({
      target: target({
        ref: { collection: "artifacts", locator: "/artifacts/eventlog/9" },
      }),
      preview: preview({ preview_type: "binary", extension: ".evtx" }),
    });
    expect(result.best).toBe("record");
  });

  it("an explicit mode other than 기록 still wins", () => {
    const result = resolveModes({
      target: target({
        ref: { collection: "artifacts", locator: "/artifacts/media-image/3" },
        preferredMode: "hex",
        sourcePath: "C:/evidence/photo.jpg",
      }),
      preview: preview({ preview_type: "image", extension: ".jpg" }),
    });
    expect(result.best).toBe("hex");
  });

  it("empty file disables hex", () => {
    const result = resolveModes({ target: target(), preview: preview({ preview_type: "binary", size: 0 }) });
    expect(reason(result, "hex")).toBe(REASONS.emptyFile);
    expect(result.best).toBe("record");
  });

  it("while loading, modes carry the loading reason", () => {
    const result = resolveModes({ target: target(), preview: null, loading: true });
    expect(result.best).toBeNull();
    expect(reason(result, "source")).toBe(REASONS.loading);
  });

  it("preview error says so first, keeps hex + meta, and explains the rest", () => {
    const result = resolveModes({ target: target(), preview: null, previewError: "403" });
    expect(result.best).toBe("record");
    expect(available(result)).toEqual(["record", "hex", "meta"]);
    expect(reason(result, "image")).toContain("403");
  });

  it("zip entry keeps hex: its bytes come from the entry range API", () => {
    const result = resolveModes({
      target: target({ sourcePath: "C:/a.zip::x.json" }),
      preview: preview({ preview_type: "json", container_path: "C:/a.zip" }),
    });
    expect(available(result)).toEqual(["source", "hex", "meta"]);
  });

  it("zip container → entry list first, hex still available", () => {
    const result = resolveModes({
      target: target({ sourcePath: "C:/a.zip" }),
      preview: preview({ path: "C:/a.zip", preview_type: "hex", extension: ".zip" }),
    });
    expect(result.best).toBe("archive");
    expect(available(result)).toEqual(["archive", "hex", "meta"]);
    expect(reason(result, "source")).toBe(REASONS.notText);
  });

  it("zip inside a zip: no entry list, says why", () => {
    const result = resolveModes({
      target: target({ sourcePath: "C:/a.zip::b.zip" }),
      preview: preview({
        path: "C:/a.zip::b.zip",
        preview_type: "hex",
        extension: ".zip",
        container_path: "C:/a.zip",
      }),
    });
    expect(result.best).toBe("record");
    expect(reason(result, "archive")).toBe(REASONS.nestedArchive);
    expect(reason(resolveModes({ target: target(), preview: preview({}) }), "archive")).toBe(
      REASONS.notArchive,
    );
  });
});

describe("tabModes: content first, 헥스 and 메타 always last", () => {
  const tabs = (result: ReturnType<typeof resolveModes>) =>
    tabModes(result.modes, result.best).map((m) => m.mode);
  const artifact = { collection: "artifacts" as const, locator: "/artifacts/browser/1" };

  it.each<[string, Partial<SourcePreview>, ViewerMode]>([
    ["a text file", { preview_type: "text", extension: ".txt" }, "source"],
    ["a PDF", { preview_type: "text", extension: ".pdf" }, "document"],
    ["a photo", { preview_type: "image", extension: ".jpg" }, "image"],
    ["a mail", { preview_type: "email", extension: ".eml" }, "email"],
    ["a video", { preview_type: "media", extension: ".mp4" }, "media"],
    ["a database", { preview_type: "sqlite", extension: ".db" }, "sqlite"],
    ["a program", { preview_type: "hex", extension: ".exe" }, "record"],
  ])("%s", (_name, body, first) => {
    const file = resolveModes({ target: target(), preview: preview(body) });
    expect(file.best).toBe(first);
    expect(tabs(file)).toEqual([first, "hex", "meta"]);
  });

  it("a record in a database leads with the record, then the database", () => {
    const result = resolveModes({
      target: target({ ref: artifact }),
      preview: preview({ preview_type: "sqlite", extension: "" }),
    });
    expect(tabs(result)).toEqual(["record", "sqlite", "hex", "meta"]);
  });

  it("a timeline event keeps its 기록 tab when another view was asked for", () => {
    const result = resolveModes({
      target: target({
        ref: { collection: "timeline", locator: "/events/4" },
        record: true,
        preferredMode: "hex",
      }),
      preview: preview({ preview_type: "hex", extension: ".evtx" }),
    });
    expect(result.best).toBe("hex");
    expect(tabs(result)).toEqual(["record", "hex", "meta"]);
  });

  it("an analysis hit inside a photo leads with the hit, a result about the photo with the photo", () => {
    const ref = { collection: "analysis" as const, kind: "c", locator: "/rows/0" };
    const photo = preview({ preview_type: "image", extension: ".jpg" });
    const hit = resolveModes({ target: target({ ref, highlight: { offset: 4096 } }), preview: photo });
    expect(tabs(hit)).toEqual(["record", "image", "hex", "meta"]);
    expect(tabs(resolveModes({ target: target({ ref }), preview: photo }))).toEqual([
      "image",
      "record",
      "hex",
      "meta",
    ]);
    const text = preview({ preview_type: "text", extension: ".txt" });
    expect(resolveModes({ target: target({ ref }), preview: text }).best).toBe("source");
  });

  it("a ZIP member opened from an artifact row is the member, not the record", () => {
    const path = "C:/evidence/a.zip::notes.txt";
    const result = resolveModes({
      target: target({ ref: { ...artifact, locator: openedPathLocator(path) }, sourcePath: path }),
      preview: preview({ preview_type: "text", extension: ".txt", container_path: "C:/evidence/a.zip" }),
    });
    expect(tabs(result)).toEqual(["source", "hex", "meta"]);
  });

  it("bytes asked for by name open first but stay in their place", () => {
    const result = resolveModes({
      target: target({ preferredMode: "hex" }),
      preview: preview({ preview_type: "text", extension: ".txt" }),
    });
    expect(result.best).toBe("hex");
    expect(tabs(result)).toEqual(["source", "hex", "meta"]);
  });
});
