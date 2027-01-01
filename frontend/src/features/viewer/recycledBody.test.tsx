import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { mockFetch } from "../case/testUtils";
import { RecycledContent } from "./RecycledContent";
import { recycledBody } from "./recycledBody";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const INDEX = "C:/e/$IAAAAAA.jpg";
const FILE = {
  paired_payload_path: "C:/e/$RAAAAAA.jpg",
  paired_payload_kind: "file",
  metadata_status: "parsed",
};

function show(
  details: Record<string, unknown>,
  over: { type?: string; collection?: string; omitted?: string[]; locator?: string } = {},
) {
  const row = {
    rowKey: "r",
    ref: {
      collection: over.collection ?? "artifacts",
      kind: "windows-filesystem",
      locator: over.locator ?? "/artifacts/0",
    },
    title: "",
    artifactType: over.type ?? "recycle-bin-entry",
    sourcePath: INDEX,
    tags: [],
    fields: { details, detailsOmitted: over.omitted },
  } as unknown as GridRow;
  const onOpenPath = vi.fn();
  render(<RecycledContent row={row} runId="r1" onOpenPath={onOpenPath} />);
  return onOpenPath;
}
const folder = (page: Record<string, unknown>) =>
  mockFetch({
    "GET /api/runs/r1/source-recycled-folder": {
      files: [],
      total: 0,
      recovered: false,
      skipped: 0,
      ...page,
    },
  });
const text = () => screen.getByTestId("viewer-recycled").textContent;

describe("recycledBody", () => {
  it.each([
    ["present", ""],
    ["partly-reused", "그 부분은 원래 내용이 아닙니다"],
    ["unconfirmed", "확인하지 못했습니다"],
  ])("%s opens the file and says what is not certain", (status, said) => {
    const body = recycledBody({ ...FILE, recycle_body_status: status });
    expect(body).toMatchObject({ open: "file", path: FILE.paired_payload_path });
    expect(body.open === "file" ? body.caution : null).toContain(said);
  });

  it.each([
    "missing",
    "empty",
    "zero-filled",
    "size-mismatch",
    "reused",
    "incomplete-copy",
    "unreadable",
    "unlisted",
    "ambiguous",
    "a-later-state",
  ])("%s gives the reason and no button", (status) => {
    const body = recycledBody({ ...FILE, recycle_body_status: status });
    expect(body).toMatchObject({ open: null, reason: expect.stringContaining("$R") });
  });

  it("a damaged record does not vouch for a file or a folder", () => {
    const damaged = { ...FILE, recycle_body_status: "present", metadata_status: "partial" };
    const said = { caution: expect.stringContaining("삭제 기록이 깨져") };
    expect(recycledBody(damaged)).toMatchObject({ open: "file", ...said });
    expect(recycledBody({ ...damaged, paired_payload_kind: "directory" })).toMatchObject({
      open: "folder",
      ...said,
    });
  });

  it("a run of 0.2.0, which gave no state, is not told that nothing is left", () => {
    const said = { caution: expect.stringContaining("예전 버전") };
    expect(recycledBody({ paired_payload_path: "C:/e/$RAAAAAA.jpg" })).toMatchObject({
      open: "file",
      ...said,
    });
    expect(recycledBody({ paired_payload_path: "" })).toMatchObject({ open: "folder", ...said });
  });
});

describe("RecycledContent", () => {
  it("one press opens the deleted file with what is not certain about it", () => {
    const onOpenPath = show({ ...FILE, recycle_body_status: "partly-reused" });
    fireEvent.click(screen.getByRole("button", { name: "지워진 파일 열기" }));
    expect(onOpenPath).toHaveBeenCalledWith(
      FILE.paired_payload_path,
      expect.stringContaining("그 부분은 원래 내용이 아닙니다"),
    );
  });

  it("is of Recycle Bin records only", () => {
    show(FILE, { type: "lnk-file" });
    expect(screen.queryByTestId("viewer-recycled")).toBeNull();
  });

  const present = { ...FILE, recycle_body_status: "present", source_path: INDEX };
  const reused = { ...present, recycle_body_status: "reused" };
  const records = (...rows: unknown[]) =>
    mockFetch({
      "GET /api/runs/r1/artifacts": { artifacts: { "windows-filesystem": { artifacts: rows } } },
    });

  it("a mark asks for the record itself before it says anything of the content", async () => {
    records({ path: INDEX, artifact_type: "recycle-bin-entry", details: present });
    show({}, { collection: "review", locator: "case-db:artifact:1" });
    expect(text()).toContain("확인하는 중");
    expect(await screen.findByRole("button", { name: "지워진 파일 열기" })).toBeTruthy();
  });

  it("a search hit that lost its state is read again, not taken for a run of 0.2.0", async () => {
    records({ path: INDEX, artifact_type: "recycle-bin-entry", details: reused });
    show(FILE, { omitted: ["recycle_body_status"], locator: "/artifacts/7" });
    expect(await screen.findByText(/다른 파일이 쓰고 있어/)).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("the file of a record finds it by the path from the evidence root, never one with a longer name", async () => {
    const other = { path: "D:/run/fs/C:/e/$IAAAAAA.jpg.bak", details: reused };
    records(other, { path: "D:\\run\\fs\\C:\\e\\$IAAAAAA.jpg", details: present });
    show({}, { type: "file-candidates", collection: "files", locator: "/candidates/1" });
    expect(await screen.findByRole("button", { name: "지워진 파일 열기" })).toBeTruthy();
  });

  it("two volumes with a record of this name are not told apart by a short path", async () => {
    records({ path: `D:/fs1/${INDEX}`, details: present }, { path: `D:/fs2/${INDEX}`, details: reused });
    show({}, { collection: "review", locator: "case-db:artifact:1" });
    expect(await screen.findByText(/확인하지 못했습니다/)).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("a file that only looks like a record gets no panel", async () => {
    const { calls } = mockFetch({ "GET /api/runs/r1/artifacts": { artifacts: {} } });
    show({}, { type: "windows-filesystem", collection: "search", locator: "x" });
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(screen.queryByTestId("viewer-recycled")).toBeNull();
  });

  it("a deleted folder lists its files; bytes that are not theirs do not open", async () => {
    folder({
      files: [
        { name: "2024/cost.xlsx", path: "C:/e/13-cost.xlsx", size: 2048, content: "free" },
        { name: "cut.docx", path: "C:/e/14-cut.docx", size: 4, content: "incomplete-copy" },
        { name: "plan.docx", path: "C:/e/12-plan.docx", size: 4, content: "reused" },
      ],
      total: 3,
      recovered: true,
      skipped: 1,
    });
    const onOpenPath = show({ recycle_body_status: "folder-files" });
    fireEvent.click(screen.getByRole("button", { name: "지워진 폴더의 파일 보기" }));
    fireEvent.click(await screen.findByRole("button", { name: "2024/cost.xlsx" }));
    expect(onOpenPath).toHaveBeenCalledWith("C:/e/13-cost.xlsx", "", "");
    for (const name of ["cut.docx", "plan.docx"])
      expect((screen.getByRole("button", { name }) as HTMLButtonElement).disabled).toBe(true);
    expect(text()).toContain("복구한 파일 3개");
    expect(text()).toContain("1곳은 빠졌습니다");

    cleanup();
    show({ recycle_body_status: "folder-files" });
    expect(await screen.findByRole("button", { name: "2024/cost.xlsx" })).toBeTruthy();

    cleanup();
    show({ recycle_body_status: "folder-files" });
    expect(screen.getByRole("button", { name: "지워진 폴더의 파일 보기" })).toBeTruthy();
  });

  it("a folder with nothing left says so", async () => {
    folder({});
    show({ paired_payload_path: "" });
    fireEvent.click(screen.getByRole("button", { name: "남은 파일 찾기" }));
    expect(await screen.findByText(/남은 파일을 찾지 못했습니다/)).toBeTruthy();
  });
});
