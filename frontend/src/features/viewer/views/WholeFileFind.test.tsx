import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SourceSearchPage } from "../../../api/viewer";
import { resetViewerSession } from "../session";
import { type Handler, installFetch, jsonResponse, preview } from "../testSupport";
import { DocumentView } from "./DocumentView";
import { SourceView } from "./SourceView";

const SIZE = 60_000_000;
const big = preview({
  path: "C:/evidence/big.log",
  name: "big.log",
  extension: ".log",
  preview_type: "binary",
  size: SIZE,
});

const page = (
  summary: SourceSearchPage["summary"],
  matches: SourceSearchPage["matches"] = [],
  more: Partial<SourceSearchPage> = {},
): SourceSearchPage => ({
  size: SIZE,
  searchable: true,
  truncated: Boolean(summary.file_resume_token),
  message: "",
  summary,
  matches,
  ...more,
});
const hit = (offset: number, snippet = "deep needle here") => ({
  offset,
  offset_hex: `0x${offset.toString(16)}`,
  byte_length: 6,
  line: `byte:${offset}`,
  snippet,
});

function show(search: Handler, query = "needle", onOpenHex = vi.fn()) {
  const calls = installFetch({
    "source-text": () => ({
      text: "head only",
      size: SIZE,
      bytes_read: 2 * 1024 * 1024,
      complete: false,
      redacted: false,
    }),
    "source-search": search,
  });
  const view = render(<SourceView runId="run-1" preview={big} terms={[]} onOpenHex={onOpenHex} />);
  return {
    calls: () => calls.filter(({ url }) => url.pathname.endsWith("/source-search")),
    onOpenHex,
    view,
    begin: async () => {
      fireEvent.change(await screen.findByTestId("text-find"), { target: { value: query } });
      fireEvent.click(screen.getByTestId("find-all-start"));
    },
  };
}
const status = () => screen.getByTestId("find-all-status").textContent;

beforeEach(() => {
  resetViewerSession();
  Element.prototype.scrollIntoView = vi.fn();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("find in a text the viewer shows only in part", () => {
  it("does not call the shown part the whole file", async () => {
    show(() => page({}));
    fireEvent.change(await screen.findByTestId("text-find"), { target: { value: "needle" } });
    expect(screen.getByTestId("text-find-count").textContent).toBe("표시한 부분에는 없음");
    fireEvent.change(screen.getByTestId("text-find"), { target: { value: "head" } });
    expect(screen.getByTestId("text-find-count").textContent).toBe("1 / 1 (표시한 부분)");
  });

  it("follows the resume tokens to the end and opens a hit at its byte offset", async () => {
    const { begin, calls, onOpenHex } = show((url) =>
      url.searchParams.get("file_resume_token") === "t1"
        ? page({ file_scan_end_offset: SIZE }, [hit(55_000_000)])
        : page({ file_scan_end_offset: 50_000_000, file_resume_token: "t1" }, [hit(3_000_000)]),
    );
    await begin();
    await waitFor(() => expect(status()).toContain("파일 전체에서 ‘needle’ 일치 2건"));
    expect(calls().map(({ url }) => url.searchParams.get("file_resume_token"))).toEqual([null, "t1"]);
    expect(calls()[0]?.url.searchParams.get("keyword")).toBe("needle");
    fireEvent.click(screen.getByRole("button", { name: "0x3473BC0" }));
    expect(onOpenHex).toHaveBeenCalledWith(55_000_000, 6);
  });

  it("cancels between windows, says how far it got, and goes on from there", async () => {
    let release: (value: SourceSearchPage) => void = () => undefined;
    const { begin, calls } = show((url) =>
      url.searchParams.has("file_resume_token")
        ? new Promise<SourceSearchPage>((resolve) => {
            release = resolve;
          })
        : page({ file_scan_end_offset: 50_000_000, file_resume_token: "t1" }, [hit(1)]),
    );
    await begin();
    await waitFor(() => expect(calls()).toHaveLength(2));
    expect(status()).toContain("찾는 중");
    expect(screen.getByRole("progressbar").getAttribute("value")).toBe("50000000");
    fireEvent.click(screen.getByTestId("find-all-cancel"));
    expect(calls()[1]?.init?.signal?.aborted).toBe(true);
    expect(status()).toContain("나머지는 확인하지 않았습니다");
    expect(status()).toContain("일치 1건");
    await act(async () => release(page({ file_scan_end_offset: SIZE }, [hit(2)])));
    expect(screen.getByTestId("find-all-hits").children).toHaveLength(1);

    fireEvent.click(screen.getByTestId("find-all-resume"));
    await waitFor(() => expect(calls()).toHaveLength(3));
    expect(calls()[2]?.url.searchParams.get("file_resume_token")).toBe("t1");
    await act(async () => release(page({ file_scan_end_offset: SIZE }, [hit(2)])));
    await waitFor(() => expect(status()).toContain("일치 2건"));
  });

  it("never reports a bare 없음 when the encoding was inferred or bytes did not decode", async () => {
    const { begin, onOpenHex } = show(() =>
      page({
        file_scan_end_offset: SIZE,
        file_text_encodings: ["cp949"],
        file_text_encoding_guessed: true,
        file_undecodable_byte_count: 3,
        file_first_undecodable_offset: 4096,
      }),
    );
    await begin();
    await waitFor(() => expect(status()).toContain("일치 없음"));
    expect(screen.getByTestId("find-all-encoding").textContent).toContain("CP949로 추정");
    expect(screen.getByTestId("find-all-undecodable").textContent).toContain("3개");
    fireEvent.click(screen.getByRole("button", { name: "첫 위치를 헥스로 열기" }));
    expect(onOpenHex).toHaveBeenCalledWith(4096);
  });

  it("keeps the hits when a later window fails, and says the search did not finish", async () => {
    const { begin } = show((url) =>
      url.searchParams.has("file_resume_token")
        ? jsonResponse({ detail: "원본 파일이 없습니다" }, 404)
        : page({ file_scan_end_offset: 50_000_000, file_resume_token: "t1" }, [hit(1)]),
    );
    await begin();
    await waitFor(() => expect(status()).toContain("끝내지 못했습니다: 원본 파일이 없습니다"));
    expect(screen.getByTestId("find-all-hits").children).toHaveLength(1);
    expect(screen.getByTestId("find-all-resume")).toBeTruthy();
  });

  it("keeps query and hits when the viewer comes back from another tab", async () => {
    const { begin, view, calls } = show(() => page({ file_scan_end_offset: SIZE }, [hit(1)]));
    await begin();
    await waitFor(() => expect(status()).toContain("일치 1건"));
    view.unmount();
    render(<SourceView runId="run-1" preview={big} terms={[]} onOpenHex={() => undefined} />);
    expect(((await screen.findByTestId("text-find")) as HTMLInputElement).value).toBe("needle");
    expect(screen.getByTestId("find-all-hits").children).toHaveLength(1);
    expect(calls()).toHaveLength(1);
  });

  it("says so when the server cannot search past the start (ZIP member, too many hits)", async () => {
    const { begin } = show(() => page({}, [hit(1)], { truncated: true }));
    await begin();
    await waitFor(() => expect(status()).toContain("서버가 앞부분만 확인했습니다"));
  });

  it("searches the whole extracted text of a document, with line numbers instead of offsets", async () => {
    installFetch({
      "source-search": () =>
        page({}, [{ offset: 90_000, line: 812, snippet: "late needle" }], { size: 40_000 }),
    });
    render(
      <DocumentView
        runId="run-1"
        preview={preview({
          name: "memo.docx",
          extension: ".docx",
          preview_type: "text",
          text: "start",
          truncated: true,
        })}
        terms={[]}
        searchHit={false}
        onOpenOriginal={() => undefined}
      />,
    );
    fireEvent.change(screen.getByTestId("text-find"), { target: { value: "needle" } });
    fireEvent.click(screen.getByRole("button", { name: "추출 본문 전체에서 찾기" }));
    await waitFor(() => expect(status()).toContain("추출 본문 전체에서 ‘needle’ 일치 1건"));
    expect(screen.getByTestId("find-all-hits").textContent).toContain("812줄");
  });
});
