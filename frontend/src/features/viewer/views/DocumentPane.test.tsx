import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { type DocumentPaneLook, fetchDocumentPane } from "../../../api/documentLook";
import type { SourcePreview } from "../../../api/viewer";
import { DocumentPane } from "./DocumentPane";
import { DocumentView } from "./DocumentView";
import { SourceView } from "./SourceView";

vi.mock("../../../api/documentLook", async (original) => ({
  ...(await original<typeof import("../../../api/documentLook")>()),
  fetchDocumentPane: vi.fn(),
}));
const answer = vi.mocked(fetchDocumentPane);

const look = (over: Partial<DocumentPaneLook>): DocumentPaneLook => ({
  shape: "page",
  kind: "docx",
  kind_name: "워드",
  named: "docx",
  mismatch: false,
  reason: "",
  ...over,
});
const page = look({
  blocks: [
    { runs: [["계약서", "b"]], align: "center", heading: 1 },
    {
      runs: [
        ["<img src=x onerror=alert(1)>", ""],
        ["그림 있음", "g"],
      ],
      align: "",
      heading: 0,
    },
    {
      rows: [
        [{ blocks: [{ runs: [["금액", "u"]], align: "", heading: 0 }], colspan: 2, rowspan: 1 }],
        [
          { blocks: [], colspan: 1, rowspan: 1 },
          { blocks: [], colspan: 1, rowspan: 1 },
        ],
      ],
    },
  ],
  more: true,
  note: "숨긴 글자가 있음",
});
const preview = (over: Partial<SourcePreview> = {}) =>
  ({
    path: "C:/e/a.docx",
    name: "a.docx",
    extension: ".docx",
    mime_type: "",
    size: 900,
    preview_type: "text",
    text: "계약서\n금액",
    truncated: false,
    ...over,
  }) as SourcePreview;
const view = (over: Partial<SourcePreview> = {}, searchHit = false) =>
  render(
    <DocumentView
      runId="r"
      preview={preview(over)}
      terms={["금액"]}
      searchHit={searchHit}
      onOpenOriginal={() => undefined}
    />,
  );
const isBefore = (first: Element, second: Element) =>
  Boolean(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING);

beforeEach(() => {
  answer.mockReset();
  answer.mockResolvedValue(page);
});
afterEach(cleanup);

it("a page is drawn from the values that were read, never as markup, and says where it ends", async () => {
  render(<DocumentPane runId="r" path="C:/e/a.docx" />);
  const pane = await screen.findByTestId("document-pane");
  await waitFor(() => expect(pane.dataset.shape).toBe("page"));
  const title = within(pane).getByText("계약서");
  expect(title.tagName).toBe("STRONG");
  expect(title.closest("p")?.dataset).toMatchObject({ align: "center", heading: "1" });
  expect(within(pane).getByText("<img src=x onerror=alert(1)>")).toBeTruthy();
  expect(pane.querySelector("img")).toBeNull();
  expect(within(pane).getByText("그림 있음").className).toBe("document-picture");
  expect(within(pane).getByText("금액").closest("td")?.colSpan).toBe(2);
  expect(pane.textContent).toContain("앞부분 어림");
  expect(pane.textContent).toContain("앞부분만 그렸습니다");
  expect(pane.textContent).toContain("숨긴 글자가 있음.");
});

it("the text is there while the shape is still being read", async () => {
  let give: (value: DocumentPaneLook) => void = () => undefined;
  answer.mockReturnValue(new Promise((resolve) => (give = resolve)));
  view();
  expect(screen.getByTitle("a.docx 추출 텍스트")).toBeTruthy();
  expect(screen.getByText("그리는 중…")).toBeTruthy();
  give(page);
  await waitFor(() => expect(screen.getByTestId("document-pane").dataset.shape).toBe("page"));
});

it("the shape stands above the text, and below it when a search opened the document", async () => {
  view();
  let pane = await screen.findByTestId("document-pane");
  expect(isBefore(pane, screen.getByTitle("a.docx 추출 텍스트"))).toBe(true);
  cleanup();
  view({}, true);
  pane = await screen.findByTestId("document-pane");
  expect(isBefore(screen.getByTitle("a.docx 추출 텍스트"), pane)).toBe(true);
  expect(screen.getByRole("button", { name: "문서 모양은 글자 아래에 있습니다" })).toBeTruthy();
});

it("a masked document and one inside another file are not asked for", () => {
  view({ redacted: true });
  cleanup();
  view({ container_path: "C:/e/a.zip" });
  cleanup();
  view({ extension: ".html" });
  expect(answer).not.toHaveBeenCalled();
});

it("what cannot be drawn says why, beside the text", async () => {
  answer.mockResolvedValue(look({ shape: "none", reason: "암호가 걸린 문서" }));
  view();
  expect((await screen.findByTestId("document-pane-none")).textContent).toContain("암호가 걸린 문서");
  expect(screen.getByTitle("a.docx 추출 텍스트")).toBeTruthy();
});

it("the slides are gone through one by one, and a hidden one says so", async () => {
  const slide = { lines: [], hidden: false, picture: false, cut: false };
  answer.mockResolvedValue(
    look({
      shape: "slides",
      count: 2,
      slides: [
        { ...slide, title: "첫 장" },
        { ...slide, title: "빼기로 한 장", hidden: true, picture: true },
      ],
    }),
  );
  render(<DocumentPane runId="r" path="C:/e/a.pptx" />);
  fireEvent.click(await screen.findByRole("button", { name: "다음 장" }));
  expect(screen.getByText("빼기로 한 장").tagName).toBe("STRONG");
  expect(screen.getByText("숨긴 슬라이드")).toBeTruthy();
  expect(screen.getByText("그림 있음")).toBeTruthy();
  expect(screen.getByText("2 / 2장")).toBeTruthy();
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "다음 장" }).disabled).toBe(true);
  fireEvent.change(screen.getByRole("combobox", { name: "슬라이드" }), { target: { value: "0" } });
  expect(screen.queryByText("숨긴 슬라이드")).toBeNull();
});

it("any sheet can be chosen, a hidden one too, and more rows be asked for", async () => {
  const sheet = (at: number) =>
    look({
      shape: "sheet",
      kind: "xlsx",
      sheet: ["거래", "장부2"][at],
      at,
      sheets: [
        { name: "거래", hidden: false },
        { name: "장부2", hidden: true },
      ],
      columns: ["A"],
      rows: [{ number: 1, cells: [`칸${at}`] }],
      more: true,
    });
  answer.mockImplementation(async (_run, _path, asked) => sheet(asked.sheet ?? 0));
  render(<DocumentPane runId="r" path="C:/e/a.xlsx" />);
  await screen.findByRole("table", { name: "거래 앞부분" });
  fireEvent.change(screen.getByRole("combobox", { name: /^시트/ }), { target: { value: "1" } });
  await screen.findByRole("table", { name: "장부2 앞부분" });
  expect(screen.getByText("숨긴 시트")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "줄 더 보기" }));
  await waitFor(() => expect(answer.mock.lastCall?.[2]).toEqual({ sheet: 1, rows: 300, columns: 16 }));
});

it("a sheet that cannot be drawn leaves the chooser, which keeps the keyboard while the next one is read", async () => {
  const sheets = ["거래", "열쇠"].map((name) => ({ name, hidden: false }));
  const drawn = look({
    shape: "sheet",
    at: 0,
    sheets,
    sheet: "거래",
    columns: ["A"],
    rows: [{ number: 1, cells: ["1"] }],
  });
  answer.mockImplementation(async (_run, _path, asked) =>
    asked.sheet === 1 ? look({ shape: "none", reason: "비밀값으로 보이는 내용이 있어 그리지 않음" }) : drawn,
  );
  render(<DocumentPane runId="r" path="C:/e/a.xlsx" />);
  const chooser = await screen.findByRole("combobox", { name: /^시트/ });
  chooser.focus();
  fireEvent.change(chooser, { target: { value: "1" } });
  expect(document.activeElement).toBe(chooser);
  expect((await screen.findByTestId("document-pane-none")).textContent).toContain(
    "이 시트의 모양을 그리지 못했습니다",
  );
  expect(screen.queryByRole("table")).toBeNull();
  expect(document.activeElement).toBe(chooser);
  fireEvent.change(chooser, { target: { value: "0" } });
  await screen.findByRole("table", { name: "거래 앞부분" });
});

it("a wider range that cannot be read leaves what was drawn", async () => {
  const drawn = look({
    shape: "sheet",
    at: 0,
    sheets: [],
    columns: ["A"],
    rows: [{ number: 1, cells: ["1"] }],
    more: true,
  });
  answer.mockImplementation(async (_run, _path, asked) =>
    asked.rows > 60 ? look({ shape: "none", reason: "읽는 데 너무 오래 걸림" }) : drawn,
  );
  render(<DocumentPane runId="r" path="C:/e/a.csv" />);
  fireEvent.click(await screen.findByRole("button", { name: "줄 더 보기" }));
  expect((await screen.findByTestId("document-pane-none")).textContent).toContain(
    "더 넓은 범위를 그리지 못했습니다",
  );
  expect(screen.getByRole("table", { name: "표 앞부분" })).toBeTruthy();
});

it("a CSV is drawn as a table above its text", async () => {
  answer.mockResolvedValue(
    look({ shape: "sheet", kind: "csv", columns: ["A"], rows: [{ number: 1, cells: ["이름"] }], sheets: [] }),
  );
  render(
    <SourceView
      runId="r"
      preview={preview({ name: "a.csv", extension: ".csv", text: "이름\n" })}
      terms={[]}
      onOpenHex={() => undefined}
    />,
  );
  expect(await screen.findByRole("table", { name: "표 앞부분" })).toBeTruthy();
  expect(screen.getByTitle("a.csv 원본 텍스트")).toBeTruthy();
});
