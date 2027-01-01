import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { makeRef, makeRow } from "./columns/common";
import { SelectionExportDialog } from "./SelectionExportDialog";
import { type FetchCall, installFetch, jsonResponse, renderWithClient } from "./testSupport";

const announceMock = vi.hoisted(() => vi.fn());
vi.mock("../../a11y", async (original) => ({
  ...(await original<typeof import("../../a11y")>()),
  announce: announceMock,
}));

const file = (n: number) =>
  makeRow(makeRef("files", `/candidates/${n}`), { title: `f${n}`, sourcePath: `C:/ev/f${n}` });
const event = makeRow(makeRef("artifacts", "/artifacts/3", "eventlog"), {
  title: "e",
  sourcePath: "C:/ev/a.evtx",
});
const output = makeRow(makeRef("outputs", "output:files"), { title: "files" });

const DONE = {
  name: "selection-1",
  row_count: 2,
  unread_row_count: 0,
  file_count: 1,
  left_out: [{ reason: "증거에서 파일을 찾지 못함", count: 1 }],
  hash_mismatch_count: 1,
  download_url: "/api/runs/r1/extract/selection-1/file",
};
const job = (status: string, more: object = {}) =>
  jsonResponse({
    export_id: "e1",
    status,
    error: null,
    progress: { message: "원본 파일을 읽는 중", percent: 40 },
    summary: {},
    ...more,
  });

function open(rows: GridRow[], unlisted = 0) {
  const onClose = vi.fn();
  renderWithClient(<SelectionExportDialog runId="r1" rows={rows} unlisted={unlisted} onClose={onClose} />);
  return onClose;
}
const start = () => fireEvent.click(screen.getByTestId("selection-export-start"));
const posted = (calls: FetchCall[]) => calls.find((c) => c.method === "POST")?.body;

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  announceMock.mockClear();
});

describe("SelectionExportDialog", () => {
  it("starts on XLSX and offers CSV, HTML and JSON", () => {
    open([file(1)]);
    const formats = within(screen.getByRole("group", { name: "파일 형식" })).getAllByRole("radio");
    expect(formats.map((radio) => (radio as HTMLInputElement).value)).toEqual([
      "xlsx",
      "csv",
      "html",
      "json",
    ]);
    expect(formats.map((radio) => (radio as HTMLInputElement).checked)).toEqual([true, false, false, false]);
  });

  it("exports with the originals, downloads the ZIP once and says what is missing or differs", async () => {
    const calls = installFetch({
      "/extract/selection-1/file": () => new Response("zip"),
      "/selection-export/e1": () => job("completed", { summary: DONE }),
      "/selection-export": () => job("queued"),
      "/telemetry": () => jsonResponse({}),
    });
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} }));
    open([file(1), event]);
    fireEvent.click(screen.getByRole("radio", { name: "CSV" }));
    fireEvent.click(screen.getByRole("checkbox", { name: /원본 파일도 함께 넣기/ }));
    start();
    const done = await screen.findByTestId("selection-export-done");
    expect(posted(calls)).toEqual({
      rows: [
        { collection: "files", kind: "", locator: "/candidates/1" },
        { collection: "artifacts", kind: "eventlog", locator: "/artifacts/3" },
      ],
      format: "csv",
      include_files: true,
    });
    expect(done.textContent).toContain("원본 파일 1개를 함께 넣었습니다");
    expect(done.textContent).toContain("해시가 처리할 때 기록한 값과 다릅니다");
    expect(done.textContent).toContain("증거에서 파일을 찾지 못함: 1개");
    await waitFor(() => expect(calls.filter((c) => c.url.endsWith("/file"))).toHaveLength(1));
    expect(announceMock).toHaveBeenCalledWith("2건을 내보냈습니다");
  });

  it("shows the progress and cancels", async () => {
    let status = "running";
    const calls = installFetch({
      "/selection-export/e1/cancel": () => {
        status = "cancelled";
        return job(status);
      },
      "/selection-export/e1": () => job(status),
      "/selection-export": () => job("queued"),
    });
    open([file(1)]);
    start();
    const progress = await screen.findByTestId("selection-export-progress");
    await waitFor(() => expect(progress.textContent).toContain("원본 파일을 읽는 중"));
    expect(within(progress).getByRole("progressbar").getAttribute("value")).toBe("40");
    fireEvent.click(screen.getByRole("button", { name: "내보내기 취소" }));
    expect(await screen.findByText("내보내기를 취소했습니다.")).toBeTruthy();
    expect(calls.some((c) => c.url.endsWith("/e1/cancel"))).toBe(true);
    expect(screen.getByTestId("selection-export-start")).toBeTruthy();
  });

  it("tells why the export failed and lets the examiner try again", async () => {
    installFetch({
      "/selection-export/e1": () => job("failed", { error: "내보낼 파일을 쓰지 못했습니다" }),
      "/selection-export": () => job("queued"),
    });
    open([file(1)]);
    start();
    expect(await screen.findByText(/내보낼 파일을 쓰지 못했습니다/)).toBeTruthy();
    expect(screen.getByTestId("selection-export-start")).toBeTruthy();
  });

  it("counts the rows it leaves out and refuses a selection without a place in the results", () => {
    open([output], 3);
    expect(screen.getByText(/3건은 지금 목록에 없어 빠집니다/)).toBeTruthy();
    expect(screen.getByText(/1건은 처리 결과에서 위치를 찾을 수 없는 행/)).toBeTruthy();
    expect(screen.getByTestId("selection-export-start").getAttribute("aria-disabled")).toBe("true");
    expect((screen.getByRole("checkbox") as HTMLInputElement).disabled).toBe(true);
  });

  it("says whether the originals are read for new hashes", () => {
    open([event]);
    expect(screen.getByText("해시는 처리할 때 기록한 값만 적습니다.")).toBeTruthy();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(screen.getByText(/해시를 새로 계산하고/)).toBeTruthy();
  });
});
