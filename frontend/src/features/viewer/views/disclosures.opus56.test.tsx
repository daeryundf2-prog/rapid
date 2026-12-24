import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { installFetch, preview } from "../testSupport";
import { EmailView } from "./EmailView";
import { ImageView } from "./ImageView";
import { MediaView } from "./MediaView";
import { SqliteView } from "./SqliteView";

const text = () => document.body.textContent ?? "";

beforeEach(() => {
  URL.createObjectURL = vi.fn(() => "blob:mock");
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("SQLite", () => {
  const show = (columnCount: number) => {
    installFetch({
      "source-sqlite-table": () => ({
        table: "good",
        columns: ["a", "b"],
        column_count: columnCount,
        primary_key_columns: [],
        rows: [{ row_number: 1, rowid: 1, values: { a: 1, b: 2 } }],
        pagination: { offset: 0, limit: 200, returned: 1, total: 1, has_next: false, next_offset: null },
      }),
    });
    render(
      <SqliteView
        runId="r1"
        preview={preview({
          preview_type: "sqlite",
          sqlite: {
            table_count: 2,
            tables: [
              { name: "good", row_count: 1 },
              { name: "mt", row_count: null, row_count_status: "error", error: "unknown tokenizer" },
            ],
          },
        })}
      />,
    );
  };

  it("names a table that cannot be read instead of an unknown row count", () => {
    show(2);
    const table = screen.getByRole("button", { name: /mt/ });
    expect(table.textContent).toContain("읽기 실패");
    expect(table.querySelector("small")?.title).toBe("unknown tokenizer");
  });

  it("says that a page leaves columns out, and only then", async () => {
    show(250);
    await screen.findByText(/열 250개 중 앞 2개만 표시합니다/);
    cleanup();
    show(2);
    await screen.findByRole("columnheader", { name: "a" });
    expect(text()).not.toContain("만 표시합니다");
  });
});

it("an attachment cut with its mail is marked as a part without a hash", () => {
  render(
    <EmailView
      runId="r1"
      preview={preview({
        preview_type: "email",
        email: {
          messages: [
            {
              index: 1,
              subject: "s",
              attachments: [
                { index: 1, filename: "cut.bin", size: 3, sha256: "", truncated: true, exportable: false },
                { index: 2, filename: "whole.bin", size: 3, sha256: "b".repeat(64), exportable: true },
              ],
            },
          ],
        },
      })}
      terms={[]}
      onCopy={() => undefined}
    />,
  );
  const [cut, whole] = ["cut.bin", "whole.bin"].map((name) => screen.getByText(name).closest("li"));
  expect(cut?.textContent).toContain("첨부가 일부뿐입니다(해시 없음)");
  expect(whole?.textContent).not.toContain("일부뿐");
});

describe("transcripts", () => {
  const show = (media: Record<string, unknown>) => {
    installFetch({ "source-file": () => new Response("x") });
    render(
      <MediaView
        runId="r1"
        preview={preview({ name: "v.mp4", mime_type: "video/mp4", preview_type: "media", media })}
        onCopy={() => undefined}
        onOpenOriginal={() => undefined}
      />,
    );
  };

  it("says how many cues of a sidecar are left out", () => {
    const cues = [{ start: "00:00:01", end: "00:00:02", text: "첫 구간" }];
    show({ transcript_sidecars: [{ name: "v.srt", cues, cue_total: 40 }] });
    expect(text()).toContain("구간 40개 중 앞 1개만 표시합니다");
    cleanup();
    show({ transcript_sidecars: [{ name: "v.srt", cues, cue_total: 1 }] });
    expect(text()).not.toContain("만 표시합니다");
  });

  it("names a refused link instead of saying there is no transcript", () => {
    show({ transcript_sidecars: [], refused_sidecar_links: ["v.srt"] });
    expect(text()).toContain("링크라 읽지 않은 전사 파일: v.srt");
    expect(text()).not.toContain("사이드카가 없습니다");
  });
});

it("a refused OCR link is named instead of 'no OCR sidecar'", async () => {
  installFetch({
    "source-file": () => new Response("png", { headers: { "content-type": "image/png" } }),
    "source-image-gallery": () => ({
      offset: 0,
      limit: 12,
      returned: 0,
      total: 0,
      has_next: false,
      items: [],
    }),
    "ocr-failures": () => ({ items: [] }),
    analyses: () => ({ analyses: [] }),
  });
  const image = { decoded: true, width: 8, height: 8, refused_sidecar_links: ["photo.ocr.txt"] };
  render(
    <ImageView
      runId="r1"
      preview={preview({ name: "photo.png", extension: ".png", preview_type: "image", image })}
      onOpenPath={() => undefined}
      onOpenOriginal={() => undefined}
    />,
  );
  await waitFor(() => expect(text()).toContain("링크라 읽지 않은 OCR 파일: photo.ocr.txt"));
  expect(text()).not.toContain("OCR 사이드카가 없습니다");
});
