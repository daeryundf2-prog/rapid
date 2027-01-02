import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as files from "../../api/caseFiles";
import { ApiError } from "../../api/client";
import { ExportCaseDialog, ImportCaseFileDialog, PlaceEvidenceDialog } from "./CaseFileDialogs";

vi.mock("../../api/caseFiles");

const shown = (node: ReactNode) =>
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      {node}
    </QueryClientProvider>,
  );
const plan = {
  size_bytes: 2048,
  file_count: 3,
  runs: 1,
  images: 0,
  extracted_bytes: 2048,
  extracted_count: 1200,
  left_out: [],
  left_out_count: 0,
  folder_evidence: 1,
  folder_report_items: 2,
  image_report_items: 3,
  notes: 0,
  suggested_path: "C:\\Users\\kim\\Documents\\RapidTriage\\2026-1.rapidcase",
};
const contents = {
  case_number: "2026-1",
  name: "사건",
  created_at: "",
  actor: "김검사",
  version: "0.2.2",
  extracted_files: false,
  copies_left_out: { files: 1200, size: 2048, pictures: 40, attachments: 5 },
  runs: 1,
  evidence: 1,
  images: 0,
  left_out: [] as files.CaseFileLeftOut[],
  left_out_count: 0,
  size_bytes: 1,
  file_bytes: 1,
  folder: "C:\\r",
  free_bytes: 1,
  same_number: true,
};

afterEach(cleanup);
beforeEach(() => {
  vi.mocked(files.currentCaseFile).mockResolvedValue({ move: { status: "idle" } });
  vi.mocked(files.planCaseFile).mockResolvedValue(plan);
  vi.mocked(files.inspectCaseFile).mockResolvedValue(contents);
});

test("the notice about personal data stands before the start, and the end shows the SHA-256", async () => {
  vi.mocked(files.exportCaseFile).mockResolvedValue({
    move: {
      id: "a",
      kind: "export",
      status: "completed",
      result: {
        path: "C:\\x.rapidcase",
        size: 5,
        sha256: "ab".repeat(32),
        images: 1,
        pictures_left_out: 40,
        attachments_left_out: 5,
        notes: ["disk.E01: 처리할 때와 SHA-256이 다름"],
      },
    },
  });
  shown(<ExportCaseDialog caseId="case-1" onClose={() => {}} />);
  expect(screen.getByTestId("case-file-private")).toBeTruthy();
  fireEvent.click(screen.getByRole("checkbox", { name: /증거에서 꺼낸 파일/ }));
  expect(screen.getByText(/원본 보기와 미리보기가 열리지 않습니다/)).toBeTruthy();
  await screen.findByText(/\(폴더, 추출 파일\) 1개의 원본은 담지 않습니다/);
  expect(screen.getByText(/사진의 작은 그림입니다/).textContent).toContain("1,200개, 2");
  expect(screen.getByText(/표시한 항목이 3개 있습니다/).textContent).toContain("이 PC에서 먼저 만드세요");
  expect(screen.getByText(/표시한 항목이 2개 있습니다/).textContent).toContain("이 PC에서 먼저 만드세요");
  fireEvent.click(screen.getByRole("button", { name: "내보내기" }));
  expect(await screen.findByText("ab".repeat(32))).toBeTruthy();
  expect(screen.getByText(/작은 그림 40개와 첨부의 첫 부분 5개/)).toBeTruthy();
  expect(screen.getByText("disk.E01: 처리할 때와 SHA-256이 다름")).toBeTruthy();
  expect(files.exportCaseFile).toHaveBeenCalledWith("case-1", {
    path: plan.suggested_path,
    extracted: false,
    images: false,
  });
});

test("a running export tells how far it is and how long it takes, and can be cancelled", async () => {
  const move = {
    id: "r",
    kind: "export" as const,
    status: "running" as const,
    phase: "파일 담기",
    done_bytes: 450,
    total_bytes: 1000,
    remaining_seconds: 480,
  };
  vi.mocked(files.exportCaseFile).mockResolvedValue({ move });
  vi.mocked(files.cancelCaseFile).mockResolvedValue({ move: { ...move, status: "cancelled" } });
  shown(<ExportCaseDialog caseId="case-1" onClose={() => {}} />);
  await screen.findByText(/\(폴더, 추출 파일\) 1개의 원본은 담지 않습니다/);
  vi.mocked(files.currentCaseFile).mockResolvedValue({ move });
  fireEvent.click(screen.getByRole("button", { name: "내보내기" }));
  const progress = await screen.findByTestId("case-file-progress");
  expect(progress.textContent).toContain("파일 담기 45%, 약 8분 남음");
  fireEvent.click(screen.getByRole("button", { name: "내보내기 취소" }));
  await waitFor(() => expect(files.cancelCaseFile).toHaveBeenCalled());
});

test("a job that another dialog ended is not shown as the result of this one", async () => {
  vi.mocked(files.currentCaseFile).mockResolvedValue({
    move: { id: "old", kind: "import", status: "completed", result: { sha256: "cd".repeat(32) } },
  });
  shown(<ImportCaseFileDialog onClose={() => {}} />);
  await waitFor(() => expect(files.currentCaseFile).toHaveBeenCalled());
  expect(screen.queryByText("cd".repeat(32))).toBeNull();
});

test("the received file is described, and a value that is no SHA-256 does not start the import", async () => {
  vi.mocked(files.importCaseFile).mockResolvedValue({
    move: { id: "b", kind: "import", status: "running", phase: "풀고 확인" },
  });
  shown(<ImportCaseFileDialog onClose={() => {}} />);
  fireEvent.change(screen.getByRole("textbox", { name: /사건 파일/ }), {
    target: { value: "C:\\usb\\a.rapidcase" },
  });
  await screen.findByTestId("case-file-contents");
  expect(screen.getByText(/따로 더합니다/)).toBeTruthy();
  const hash = screen.getByLabelText(/보낸 사람이 알려 준/);
  fireEvent.change(hash, { target: { value: "123" } });
  fireEvent.click(screen.getByRole("button", { name: "가져오기" }));
  expect(files.importCaseFile).not.toHaveBeenCalled();
  fireEvent.change(hash, { target: { value: "ef ".repeat(32) } });
  fireEvent.click(screen.getByRole("button", { name: "가져오기" }));
  expect(await screen.findByTestId("case-file-progress")).toBeTruthy();
  expect(files.importCaseFile).toHaveBeenCalledWith({
    path: "C:\\usb\\a.rapidcase",
    folder: "C:\\r",
    expected_sha256: "ef".repeat(32),
  });
});

test("a small file that fills the drive, and what stayed on the other PC, are told before the import", async () => {
  vi.mocked(files.inspectCaseFile).mockResolvedValue({
    ...contents,
    size_bytes: 900 * 1024 ** 3,
    file_bytes: 1024 ** 3,
    left_out: [{ name: "runs/1/NUL", reason: "Windows 장치 이름" }],
    left_out_count: 7,
  });
  shown(<ImportCaseFileDialog onClose={() => {}} />);
  fireEvent.change(screen.getByRole("textbox", { name: /사건 파일/ }), {
    target: { value: "C:\\a.rapidcase" },
  });
  expect((await screen.findByText(/드라이브를 채우려고/)).textContent).toContain("900");
  expect(screen.getByText("보낸 PC에서 담지 않은 것 7개")).toBeTruthy();
  expect(screen.getByText("runs/1/NUL: Windows 장치 이름")).toBeTruthy();
});

test("what became of an import that the PC stopped is told, and not as the result of this one", async () => {
  vi.mocked(files.currentCaseFile).mockResolvedValue({
    move: {
      id: "s",
      kind: "import",
      status: "failed",
      after_a_stop: true,
      error: "지난번 가져오기가 끝나지 않았습니다",
    },
  });
  shown(<ImportCaseFileDialog onClose={() => {}} />);
  expect((await screen.findByTestId("case-file-stopped")).textContent).toContain("지난번 가져오기가");
  expect(screen.queryByText(/더해지지 않았습니다/)).toBeNull();
});

test("a case without a run says where it is instead of a button that opens nothing", async () => {
  vi.mocked(files.importCaseFile).mockResolvedValue({
    move: {
      id: "n",
      kind: "import",
      status: "completed",
      result: { sha256: "ab".repeat(32), case_id: "c", case_number: "1", run_ids: [] },
    },
  });
  shown(<ImportCaseFileDialog onClose={() => {}} />);
  fireEvent.change(screen.getByRole("textbox", { name: /사건 파일/ }), {
    target: { value: "C:\\a.rapidcase" },
  });
  await screen.findByTestId("case-file-contents");
  fireEvent.click(screen.getByRole("button", { name: "가져오기" }));
  expect(await screen.findByText(/처리 작업이 없는 사건입니다/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "사건 열기" })).toBeNull();
});

test("evidence of another size is named before it is placed", async () => {
  vi.mocked(files.placeEvidence).mockRejectedValueOnce(new ApiError("적힌 크기와 다릅니다", 409, null));
  vi.mocked(files.placeEvidence).mockResolvedValueOnce({ evidence_number: "1" } as never);
  const onClose = vi.fn();
  shown(<PlaceEvidenceDialog caseId="c" citationId="e" onClose={onClose} />);
  fireEvent.change(screen.getByRole("textbox", { name: /증거 위치/ }), { target: { value: "D:\\disk.E01" } });
  fireEvent.click(screen.getByRole("button", { name: "지정" }));
  fireEvent.click(await screen.findByRole("button", { name: "그래도 지정" }));
  await waitFor(() => expect(onClose).toHaveBeenCalled());
  expect(vi.mocked(files.placeEvidence).mock.calls.map((call) => call[3])).toEqual([false, true]);
});
