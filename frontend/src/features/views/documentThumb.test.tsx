import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DocumentLook } from "../../api/documentLook";
import type { GridRow } from "../../contracts/collection";

const fetchDocumentLook = vi.hoisted(() => vi.fn());
const fetchDocumentPicture = vi.hoisted(() => vi.fn());
const pdfPage = vi.hoisted(() => vi.fn());
vi.mock("../../api/documentLook", () => ({ fetchDocumentLook, fetchDocumentPicture }));
vi.mock("./pdfPage", () => ({ pdfPage }));

import { DocumentThumb } from "./DocumentThumb";
import { isDocumentRow } from "./thumbnails";

const LOOK: DocumentLook = {
  shape: "none",
  kind: "xlsx",
  kind_name: "엑셀",
  named: "xlsx",
  mismatch: false,
  reason: "",
  size: 100,
};

beforeEach(() => {
  URL.createObjectURL = () => "blob:picture";
  URL.revokeObjectURL = () => undefined;
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function drawn(look: Partial<DocumentLook>, wait: string | RegExp) {
  fetchDocumentLook.mockResolvedValue({ ...LOOK, ...look });
  const { container } = render(<DocumentThumb runId="r1" path="C:/ev/a.xlsx" size={160} />);
  await screen.findByText(wait);
  return container;
}

describe("DocumentThumb", () => {
  it("draws the cells with their row and column names, and says what is hidden", async () => {
    const rows = [
      { number: 1, cells: ["금액", ""] },
      { number: 3, cells: ["1,250,000", "가"] },
    ];
    const look: Partial<DocumentLook> = { shape: "sheet", columns: ["A", "C"], rows, note: "숨긴 시트 1개" };
    const tile = await drawn(look, "1,250,000");
    expect([...tile.querySelectorAll("th")].map((cell) => cell.textContent)).toEqual([
      "",
      "A",
      "C",
      "1",
      "3",
    ]);
    expect(tile.textContent).toContain("앞부분 어림");
    expect(screen.getByRole("img").getAttribute("aria-label")).toContain("숨긴 시트 1개");
  });

  it("tells a stored picture from the document itself, and a wrong name from the right one", async () => {
    fetchDocumentPicture.mockResolvedValue(new Blob(["x"]));
    const look = { shape: "page", kind_name: "한글", named: "pdf", mismatch: true, picture: true } as const;
    await drawn(look, "파일에 저장된 미리 보기");
    expect(screen.getByRole("img", { name: /실제 형식은 한글\(이름은 \.pdf\)/ })).toBeTruthy();
  });

  it("shows the text of a document whose stored picture cannot be read", async () => {
    fetchDocumentPicture.mockRejectedValue(new Error("깨진 그림"));
    const tile = await drawn(
      { shape: "page", kind: "docx", picture: true, lines: ["계약서 본문"] },
      "계약서 본문",
    );
    expect(tile.textContent).toContain("앞부분 어림");
  });

  it("says why a PDF is not drawn, and does not call that a page of it", async () => {
    pdfPage.mockRejectedValue(new Error("암호가 걸린 PDF"));
    const tile = await drawn({ shape: "pdf", kind: "pdf", kind_name: "PDF" }, "암호가 걸린 PDF");
    expect(tile.textContent).toContain("미리 보기 없음");
    expect(tile.textContent).not.toContain("첫 쪽");
  });

  it("does not load a very large PDF", async () => {
    await drawn({ shape: "pdf", kind: "pdf", size: 31_000_000 }, /30 MB가 넘는/);
    expect(pdfPage).not.toHaveBeenCalled();
  });
});

it("files are drawn as documents; members of an archive, folders and artifact rows are not", () => {
  const row = (sourcePath: string, collection = "files", fields = {}) =>
    ({ ref: { collection }, sourcePath, fields }) as unknown as GridRow;
  expect(isDocumentRow(row("C:/ev/a.XLSX"))).toBe(true);
  expect(isDocumentRow(row("C:/ev/a.hwp", "docs"))).toBe(true);
  expect(isDocumentRow(row("C:/ev/a.zip::b.pdf"))).toBe(false);
  expect(isDocumentRow(row("C:/ev/a.pdf", "files", { isDirectory: true }))).toBe(false);
  expect(isDocumentRow(row("C:/ev/a.pdf", "artifacts"))).toBe(false);
  expect(isDocumentRow(row("C:/ev/a.exe"))).toBe(false);
});
