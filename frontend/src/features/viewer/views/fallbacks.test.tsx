// What each typed view shows when it cannot show the file the usual way.
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useAppStore } from "../../../state/store";
import { installFetch, jsonResponse, preview } from "../testSupport";
import { DocumentView } from "./DocumentView";
import { EmailView } from "./EmailView";
import { ImageView } from "./ImageView";
import { MediaView } from "./MediaView";
import { FULL_TEXT_MAX_BYTES, LINE_WINDOW, SourceView } from "./SourceView";

beforeEach(() => {
  URL.createObjectURL = vi.fn(() => "blob:mock");
  URL.revokeObjectURL = vi.fn();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const unavailable = () => document.querySelector(".viewer-unavailable");

describe("ImageView: a format the browser cannot decode", () => {
  it("shows the server's JPEG instead, then 원본 받기 when that cannot be shown either", async () => {
    const calls = installFetch({
      "source-file": () => new Response("II*"),
      "source-thumbnail": () => new Response("jpeg"),
      "source-image-gallery": () => ({
        offset: 0,
        limit: 12,
        returned: 0,
        total: 0,
        has_next: false,
        items: [],
      }),
    });
    const rendition = () => calls.find((call) => call.url.pathname.endsWith("/source-thumbnail"));
    const onOpenOriginal = vi.fn();
    render(
      <ImageView
        runId="run-1"
        preview={preview({
          path: "C:/evidence/scan.tiff",
          name: "scan.tiff",
          extension: ".tiff",
          preview_type: "image",
          image: {},
        })}
        onOpenPath={() => undefined}
        onOpenOriginal={onOpenOriginal}
      />,
    );
    const original = await screen.findByAltText("scan.tiff");
    expect(rendition()).toBeUndefined();

    fireEvent.error(original);
    await waitFor(() => expect(rendition()).toBeDefined());
    expect(rendition()?.url.searchParams.get("size")).toBe("512");
    expect(rendition()?.url.searchParams.get("path")).toBe("C:/evidence/scan.tiff");
    const served = await screen.findByAltText("scan.tiff");
    // The rendition is labelled as a preview, with its size limit.
    expect(document.querySelector(".image-figure > p.viewer-note")?.textContent).toContain("512px");
    expect(unavailable()).toBeNull();

    fireEvent.error(served);
    expect(unavailable()).not.toBeNull();
    expect(screen.queryByAltText("scan.tiff")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "원본 받기" }));
    expect(onOpenOriginal).toHaveBeenCalledTimes(1);
  });
});

describe("ImageView: an SVG original", () => {
  it("shows it from a data: URL, never a blob: URL in the console's origin", async () => {
    installFetch({
      "source-file": () =>
        new Response('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', {
          headers: { "content-type": "image/svg+xml" },
        }),
      "source-image-gallery": () => ({
        offset: 0,
        limit: 12,
        returned: 0,
        total: 0,
        has_next: false,
        items: [],
      }),
    });
    render(
      <ImageView
        runId="run-1"
        preview={preview({
          path: "C:/evidence/logo.svg",
          name: "logo.svg",
          extension: ".svg",
          mime_type: "image/svg+xml",
          preview_type: "image",
          image: {},
        })}
        onOpenPath={() => undefined}
        onOpenOriginal={() => undefined}
      />,
    );
    const image = await screen.findByAltText("logo.svg");
    expect(image.getAttribute("src")).toMatch(/^data:image\/svg\+xml;base64,/);
    expect(URL.createObjectURL).not.toHaveBeenCalled();
  });
});

describe("ImageView: a server without an image decoder", () => {
  const renderJpeg = (image: Record<string, unknown>) => {
    installFetch({
      "source-file": () => new Response("jpeg", { headers: { "content-type": "image/jpeg" } }),
      "source-image-gallery": () => ({
        offset: 0,
        limit: 12,
        returned: 0,
        total: 0,
        has_next: false,
        items: [],
      }),
    });
    render(
      <ImageView
        runId="run-1"
        preview={preview({
          path: "C:/evidence/a.jpg",
          name: "a.jpg",
          extension: ".jpg",
          preview_type: "image",
          image,
        })}
        onOpenPath={() => undefined}
        onOpenOriginal={() => undefined}
      />,
    );
  };

  it("says 썸네일 꺼짐(Pillow 없음), not a decoding failure of the file", () => {
    renderJpeg({ decoded: false, decode_status: "decoder-unavailable" });
    const caption = document.querySelector("figcaption")?.textContent ?? "";
    expect(caption).toContain("썸네일 꺼짐(Pillow 없음)");
    expect(caption).not.toContain("디코딩 실패");
  });

  it("says the pixel ceiling, not a decoding failure, for an image too large to decode", () => {
    renderJpeg({ decoded: false, decode_status: "decoder-pixel-limit" });
    const caption = document.querySelector("figcaption")?.textContent ?? "";
    expect(caption).toContain("픽셀 수 상한 초과");
    expect(caption).not.toContain("디코딩 실패");
  });

  it("keeps 디코딩 실패 for a file the decoder could not read", () => {
    renderJpeg({ decoded: false, decode_status: "decode-failed" });
    expect(document.querySelector("figcaption")?.textContent).toContain("디코딩 실패(메타데이터만)");
  });
});

describe("MediaView: a codec the browser cannot play", () => {
  it("replaces the player with the reason and 원본 받기", async () => {
    installFetch({ "source-file": () => new Response("mp4v") });
    const onOpenOriginal = vi.fn();
    render(
      <MediaView
        runId="run-1"
        preview={preview({
          path: "C:/evidence/clip.mp4",
          name: "clip.mp4",
          extension: ".mp4",
          mime_type: "video/mp4",
          preview_type: "media",
          media: {},
        })}
        onCopy={() => undefined}
        onOpenOriginal={onOpenOriginal}
      />,
    );
    const player = await screen.findByLabelText("clip.mp4 재생");
    expect(unavailable()).toBeNull();
    fireEvent.error(player);
    expect(unavailable()).not.toBeNull();
    expect(screen.queryByLabelText("clip.mp4 재생")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "원본 받기" }));
    expect(onOpenOriginal).toHaveBeenCalledTimes(1);
  });
});

describe("SourceView: a text file the server previewed as bytes (over its size limit)", () => {
  const oversized = preview({
    path: "C:/evidence/big.log",
    name: "big.log",
    extension: ".log",
    preview_type: "binary",
    size: 30_000_000,
    message: "Text extraction failed: log file exceeds text extraction size limit",
  });

  it("reads the start of the original as text and says where it stops", async () => {
    const line = `${"x".repeat(99)}\n`;
    const calls = installFetch({
      "source-text": () => ({
        text: line.repeat(Math.ceil(FULL_TEXT_MAX_BYTES / line.length)),
        size: 30_000_000,
        bytes_read: FULL_TEXT_MAX_BYTES,
        complete: false,
        redacted: false,
      }),
    });
    render(<SourceView runId="run-1" preview={oversized} terms={[]} onOpenHex={() => undefined} />);
    expect((await screen.findByTestId("source-prefix-note")).textContent).toContain("2 MB");
    expect(document.querySelectorAll(".viewer-line")).toHaveLength(LINE_WINDOW);
    expect(calls[0]?.url.pathname).toBe("/api/runs/run-1/source-text");
    expect(calls[0]?.url.searchParams.get("path")).toBe("C:/evidence/big.log");
    expect(calls[0]?.url.searchParams.get("max_bytes")).toBe(String(FULL_TEXT_MAX_BYTES));
    expect(screen.queryByTestId("source-redacted-note")).toBeNull();
  });

  it("shows the read error instead of an empty view", async () => {
    installFetch({ "source-text": () => jsonResponse({ detail: "원본 파일이 없습니다" }, 404) });
    render(<SourceView runId="run-1" preview={oversized} terms={[]} onOpenHex={() => undefined} />);
    await waitFor(() =>
      expect(document.querySelector(".error-text")?.textContent).toContain("원본 파일이 없습니다"),
    );
    expect(document.querySelector(".viewer-empty")).toBeNull();
  });
});

/** A BitLocker recovery key as the server masks it (antiforensics.mask_recovery_password). */
const MASKED_KEY = "XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXX53";

describe("SourceView: secrets in the text views", () => {
  const masked = (complete: boolean) => ({
    text: `복구 키: ${MASKED_KEY}\n`,
    size: 30_000_000,
    bytes_read: 64,
    complete,
    redacted: true,
  });

  it("shows the server's masked text past the size limit and says that it is masked", async () => {
    const calls = installFetch({ "source-text": () => masked(false) });
    render(
      <SourceView
        runId="run-1"
        preview={preview({
          path: "C:/evidence/keys.log",
          name: "keys.log",
          extension: ".log",
          size: 30_000_000,
        })}
        terms={[]}
        onOpenHex={() => undefined}
      />,
    );
    expect((await screen.findByTestId("source-redacted-note")).textContent).toContain("원본 받기");
    expect(screen.getByText(`복구 키: ${MASKED_KEY}`)).toBeTruthy();
    expect(calls.map((call) => call.url.pathname)).toEqual(["/api/runs/run-1/source-text"]);
  });

  it("reads 더 보기 through the server's redaction, never the raw source-file", async () => {
    const calls = installFetch({ "source-text": () => masked(true) });
    render(
      <SourceView
        runId="run-1"
        preview={preview({
          path: "C:/evidence/notes.txt",
          name: "notes.txt",
          extension: ".txt",
          preview_type: "text",
          text: "앞부분",
          truncated: true,
        })}
        terms={[]}
        onOpenHex={() => undefined}
      />,
    );
    expect(screen.queryByTestId("source-redacted-note")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "더 보기 (최대 2 MB)" }));
    expect(await screen.findByTestId("source-redacted-note")).toBeTruthy();
    expect(screen.getByText(`복구 키: ${MASKED_KEY}`)).toBeTruthy();
    expect(calls.map((call) => call.url.pathname)).toEqual(["/api/runs/run-1/source-text"]);
  });
});

describe("server-masked previews say so in every text view", () => {
  const masked = { text: `키 ${MASKED_KEY}`, redacted: true } as const;

  it("source view (JSON, XML, plain text)", () => {
    for (const extension of [".json", ".xml", ".ps1"]) {
      render(
        <SourceView
          runId="run-1"
          preview={preview({ name: `a${extension}`, extension, preview_type: "text", ...masked })}
          terms={[]}
          onOpenHex={() => undefined}
        />,
      );
      expect(screen.getByTestId("source-redacted-note")).toBeTruthy();
      expect(screen.getByText(`키 ${MASKED_KEY}`)).toBeTruthy();
      cleanup();
    }
  });

  it("extracted document text", () => {
    render(
      <DocumentView
        runId="run-1"
        preview={preview({ name: "memo.docx", extension: ".docx", preview_type: "text", ...masked })}
        terms={[]}
        searchHit={false}
        onOpenOriginal={() => undefined}
      />,
    );
    expect(screen.getByTestId("source-redacted-note")).toBeTruthy();
  });

  it("email bodies", () => {
    render(
      <EmailView
        runId="run-1"
        preview={preview({
          name: "mail.eml",
          extension: ".eml",
          preview_type: "email",
          redacted: true,
          email: { messages: [{ index: 1, subject: "키", body_preview: MASKED_KEY }] },
        })}
        terms={[]}
        onCopy={() => undefined}
      />,
    );
    expect(screen.getByTestId("source-redacted-note")).toBeTruthy();
  });

  it("shows mailbox conversations only after a selected record opens the whole mailbox", () => {
    const selected = { index: 1, subject: "Selected record" };
    render(
      <EmailView
        runId="run-1"
        preview={preview({
          email: {
            messages: [selected, { index: 2, subject: "Other message" }],
            conversation_view: { threads: [{ subject: "Other conversation", participants: ["reader"] }] },
          },
        })}
        selection={{ message: selected }}
        terms={[]}
        onCopy={() => undefined}
      />,
    );
    expect(screen.getByRole("article", { name: selected.subject })).toBeTruthy();
    expect(screen.queryByText("Other conversation")).toBeNull();
    expect(screen.queryByText("reader")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "메일함 전체 보기" }));
    expect(screen.getByRole("heading", { name: "Other message" })).toBeTruthy();
    expect(screen.getByText("Other conversation")).toBeTruthy();
    expect(screen.getByText("reader")).toBeTruthy();
  });

  it("saves one attachment, then shows the SHA-256 the server sent with its bytes", async () => {
    const calls: string[] = [];
    installFetch({
      "source-email-attachment": (url) => {
        calls.push(url.search);
        return new Response("bytes", {
          headers: {
            "content-disposition": "attachment; filename*=UTF-8''%EA%B3%84%EC%95%BD.docx",
            "x-rapidtriage-sha256": "ab".repeat(32),
            "x-rapidtriage-recorded": "yes",
          },
        });
      },
    });
    const message = {
      index: 2,
      subject: "계약",
      attachments: [{ index: 3, filename: "계약.docx", size: 5 }],
    };
    render(
      <EmailView
        runId="run-1"
        preview={preview({ email: { messages: [message] } })}
        terms={[]}
        onCopy={() => undefined}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "계약.docx 저장" }));
    expect(await screen.findByText(`sha256 ${"ab".repeat(32)}`)).toBeTruthy();
    expect(calls).toHaveLength(1);
    const query = new URLSearchParams(calls[0]);
    expect([query.get("message_index"), query.get("attachment_index"), query.get("download")]).toEqual([
      "2",
      "3",
      "1",
    ]);
  });

  it("saves an attachment of an attached mail by the numbers that lead to it", async () => {
    const calls: string[] = [];
    installFetch({
      "source-email-attachment": (url) => {
        calls.push(url.search);
        return new Response("bytes", { headers: { "x-rapidtriage-sha256": "cd".repeat(32) } });
      },
    });
    const enclosed = { within: [2, 1], index: 3, filename: "단가.xlsx", size: 5, enclosed_in: "원본.msg" };
    const attachments = [{ index: 2, filename: "전달.msg", enclosed_attachments: [enclosed] }];
    render(
      <EmailView
        runId="run-1"
        preview={preview({ email: { messages: [{ index: 1, subject: "전달", attachments }] } })}
        terms={[]}
        onCopy={() => undefined}
      />,
    );
    expect(screen.getByText("원본.msg > 단가.xlsx")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "단가.xlsx 저장" }));
    expect(await screen.findByText(`sha256 ${"cd".repeat(32)}`)).toBeTruthy();
    const query = new URLSearchParams(calls[0]);
    expect([query.getAll("within"), query.get("attachment_index")]).toEqual([["2", "1"], "3"]);
  });

  it("one mail: its time in the display zone with the raw header beside it, nothing said twice", () => {
    useAppStore.getState().setTimezone("Asia/Seoul");
    const raw = "Mon, 05 Jan 2026 00:30:00 +0000";
    const only = { index: 1, subject: "견적 송부", date: raw, date_iso: "2026-01-05T00:30:00+00:00" };
    const threads = [{ subject: "견적 송부", message_count: 1, first_date: raw }];
    const { container } = render(
      <EmailView
        runId="run-1"
        preview={preview({ email: { messages: [only], conversation_view: { threads } } })}
        terms={[]}
        onCopy={() => undefined}
      />,
    );
    const date = screen.getByText(raw);
    expect(date.tagName).toBe("SMALL");
    expect(date.parentElement?.textContent).toBe(`2026-01-05 09:30:00 KST ${raw}`);
    expect(container.textContent).not.toContain("견적 송부");
    expect(screen.queryByTestId("email-threads")).toBeNull();
    useAppStore.getState().setTimezone(null);
  });

  it("메일: 대화 목록 · 숨은 참조 · 공유 링크가 화면에 나온다", () => {
    const copied: string[] = [];
    render(
      <EmailView
        runId="run-1"
        preview={preview({
          name: "mail.mbox",
          extension: ".mbox",
          preview_type: "email",
          email: {
            message_count: 2,
            thread_count: 1,
            conversation_view: {
              threads: [
                {
                  thread_id: "t1",
                  subject: "분기 자료",
                  message_count: 2,
                  participants: ["a@example.test", "b@example.test"],
                  first_date: "2026-02-02T09:00:00Z",
                  last_date: "2026-02-02T11:00:00Z",
                  attachment_count: 1,
                },
              ],
            },
            messages: [
              {
                index: 1,
                subject: "분기 자료",
                from: "a@example.test",
                to: "b@example.test",
                cc: "c@example.test",
                bcc: "hidden@example.test",
                date: "2026-02-02T09:00:00Z",
                body_preview: "공유합니다",
                share_links: [{ url: "https://drive.google.com/file/d/Q1/view", host: "drive.google.com" }],
              },
              {
                index: 2,
                subject: "Re: 분기 자료",
                from: "b@example.test",
                to: "a@example.test",
                in_reply_to: "<m1@example.test>",
                body_preview: "받았습니다",
              },
            ],
          },
        })}
        terms={[]}
        onCopy={(text) => copied.push(text)}
      />,
    );
    // 어떻게 오갔는지: one line per conversation, with who was in it and when.
    const threads = screen.getByTestId("email-threads");
    expect(threads.textContent).toContain("분기 자료");
    expect(threads.textContent).toContain("메시지 2개");
    expect(threads.textContent).toContain("첨부 1개");
    expect(threads.textContent).toContain("a@example.test, b@example.test");
    // 누구한테 있는지: Bcc was never shown before.
    expect(screen.getByText("숨은 참조")).toBeTruthy();
    expect(screen.getByText("hidden@example.test")).toBeTruthy();
    expect(screen.getByText("답장 대상")).toBeTruthy();
    // 드라이브 링크가 언제 나갔는지: the copy carries the date and the sender with the link.
    expect(screen.getByText("drive.google.com")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "링크·발신 복사" }));
    expect(copied[0]).toBe(
      "2026-02-02T09:00:00Z a@example.test → To: b@example.test Cc: c@example.test Bcc: hidden@example.test : https://drive.google.com/file/d/Q1/view",
    );
  });

  it("no note when nothing was masked", () => {
    render(
      <SourceView
        runId="run-1"
        preview={preview({ name: "a.log", extension: ".log", preview_type: "text", text: "평문" })}
        terms={[]}
        onOpenHex={() => undefined}
      />,
    );
    expect(screen.queryByTestId("source-redacted-note")).toBeNull();
  });
});

it("distinguishes a cut attachment with unknown length from an empty one", () => {
  const attachments = [
    { index: 1, size: null, truncated: true },
    { index: 2, size: 0 },
  ];
  render(
    <EmailView
      runId="mail"
      onCopy={() => undefined}
      terms={[]}
      preview={preview({ email: { messages: [{ index: 1, attachments }] } })}
    />,
  );
  expect(screen.getByText(/크기 모름.*잘림/)).toBeTruthy();
  expect(screen.getAllByText(/0 B/)).toHaveLength(1);
});

it("discloses a limited XML outline even with a complete body", () => {
  render(
    <SourceView
      runId="xml"
      onOpenHex={() => undefined}
      terms={[]}
      preview={preview({
        extension: ".xml",
        preview_type: "xml",
        text: "<r/>",
        truncated: false,
        xml: { root_tag: "r", nodes: [{ tag: "r" }], truncated: true },
      })}
    />,
  );
  expect(screen.getByText(/XML 구조.*구조 요약이 제한/)).toBeTruthy();
});
