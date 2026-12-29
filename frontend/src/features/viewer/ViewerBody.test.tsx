import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { SourcePreview } from "../../api/viewer";
import type { RowRef } from "../../contracts/rowRef";
import type { ViewerMode } from "../../contracts/viewer";
import { hexRangeHandler, installFetch, preview, target } from "./testSupport";
import { ViewerBody } from "./ViewerBody";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function showMode(mode: ViewerMode, body: SourcePreview, ref?: RowRef) {
  const calls = installFetch({ "source-hex-range": hexRangeHandler(body.size) });
  const onOpenOriginal = vi.fn();
  const onShowHex = vi.fn();
  render(
    <ViewerBody
      target={target({ sourcePath: body.path, ...(ref ? { ref } : {}) })}
      mode={mode}
      resolving={false}
      highlight={undefined}
      previewState={{ status: "ok", data: body, error: null }}
      metadata={null}
      metadataError={null}
      hashBusy={false}
      row={null}
      head={null}
      terms={["계약"]}
      onComputeHash={() => undefined}
      onOpenHex={() => undefined}
      onOpenPath={() => undefined}
      onCopy={() => undefined}
      onOpenOriginal={onOpenOriginal}
      onShowHex={onShowHex}
    />,
  );
  return { calls, onOpenOriginal, onShowHex };
}

const spreadsheet = (overrides: Partial<SourcePreview> = {}) =>
  preview({
    path: "C:/evidence/ledger.xls",
    name: "ledger.xls",
    extension: ".xls",
    mime_type: "application/vnd.ms-excel",
    preview_type: "hex",
    size: 6000,
    ...overrides,
  });

const overview = async () => (await screen.findByTestId("viewer-no-content")).textContent ?? "";

describe("ViewerBody: a file whose content cannot be shown", () => {
  it("says what the server knows about a locked document", async () => {
    showMode("record", spreadsheet({ content_note: "암호가 걸린 문서라 본문을 읽지 못했습니다." }));
    const text = await overview();
    expect(text).toContain("암호가 걸린 문서라");
    expect(text).not.toContain("글자를 찾지 못했습니다");
  });

  it("says why and what it is, reads no bytes, and offers them on request", async () => {
    const { calls, onOpenOriginal, onShowHex } = showMode("record", spreadsheet());
    const text = await overview();
    expect(text).toContain("이 문서에서 글자를 찾지 못했습니다");
    expect(text).toContain("6,000바이트");
    expect(text).toContain("application/vnd.ms-excel");
    expect(screen.queryByRole("grid")).toBeNull();
    expect(calls.filter((c) => c.url.pathname.endsWith("source-hex-range"))).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "원본 받기" }));
    expect(onOpenOriginal).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "헥스 보기" }));
    expect(onShowHex).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["System.evtx", 1],
    ["DemGun.lnk", 1],
    ["setup.exe", 0],
  ])("%s has a button to the records read out of it only when a list reads them", async (name, buttons) => {
    showMode(
      "record",
      spreadsheet({ path: `C:/evidence/${name}`, name, extension: name.slice(-5), mime_type: "" }),
    );
    await overview();
    expect(screen.queryAllByRole("button", { name: "뽑은 기록 보기" })).toHaveLength(buttons);
  });

  it.each<[string, Partial<SourcePreview>, string]>([
    [
      "the server's own message when its preview failed",
      { preview_type: "binary", message: "Text extraction failed: too large" },
      "Text extraction failed: too large",
    ],
    ["an empty file", { size: 0 }, "빈 파일(0바이트)"],
    ["a hive, by its name", { name: "NTUSER.DAT", extension: ".DAT" }, "레지스트리 하이브 (파일 이름 기준)"],
    [
      "a document inside a ZIP, whose text was never extracted",
      { extension: ".docx", container_path: "C:/evidence/a.zip" },
      "압축 파일 안의 문서는 여기서 글자를 뽑지 않습니다",
    ],
    ["a program", { name: "setup.exe", extension: ".exe" }, "실행 파일 (파일 이름 기준)"],
  ])("%s", async (_name, overrides, expected) => {
    showMode("record", spreadsheet(overrides));
    expect(await overview()).toContain(expected);
  });

  it("offers no hex for an empty file", async () => {
    showMode("record", spreadsheet({ size: 0 }));
    await overview();
    expect(screen.queryByRole("button", { name: "헥스 보기" })).toBeNull();
  });

  it("a record opened by a link whose row is not found shows the file, never a blank panel", async () => {
    showMode("record", spreadsheet(), { collection: "artifacts", kind: "browser", locator: "/artifacts/9" });
    expect(await overview()).toContain("C:/evidence/ledger.xls");
  });

  it("a search hit in a file's own collection opens its document on the text that was hit", async () => {
    showMode(
      "document",
      spreadsheet({ name: "a.pdf", extension: ".pdf", preview_type: "text", text: "이 계약은 무효" }),
      { collection: "files", locator: "/candidates/3", source: "files" },
    );
    expect((await screen.findByRole("button", { name: /^추출 텍스트/ })).getAttribute("aria-pressed")).toBe(
      "true",
    );
  });

  it("the hex tab is the grid alone", () => {
    showMode("hex", spreadsheet());
    expect(screen.getByRole("grid")).toBeTruthy();
    expect(screen.queryByTestId("viewer-no-content")).toBeNull();
  });
});
