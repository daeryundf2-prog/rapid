import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_SEARCH_OPTIONS, searchQueryString } from "../../api/keywordPacks";
import { setReviewer } from "../review/author";
import { CasePicker, DeleteCaseDialog } from "./CasePicker";
import { buildCaseCommands } from "./commands";
import { useCaseDialogs } from "./dialogs";
import { NO_CANDIDATES_REASON } from "./exports";
import { ImportDialog } from "./ImportDialog";
import { RemoveCaseDialog } from "./RemoveCaseDialog";
import { ReportDialog } from "./ReportDialog";
import { RunDialog } from "./RunDialog";
import { buildRunBody, DEFAULT_RUN_FORM, validateRunForm } from "./runForm";
import { mockFetch, type RecordedCall, renderWithQuery } from "./testUtils";

/** Field names of RunCreateRequest in rapidtriage/api/app/models.py. */
const RUN_CREATE_FIELDS = [
  "root",
  "mode",
  "output_dir",
  "input_kind",
  "rules",
  "dry_run",
  "read_only",
  "max_extract_size_bytes",
  "max_file_count",
  "memory_cap_bytes",
  "e01_partition_start_sector",
  "overwrite",
  "resume",
  "extract",
  "known_good_hash_feeds",
  "hide_known_good",
  "known_good_max_hash_bytes",
  "wait",
];

const ctx = {
  runId: "r1",
  collection: null,
  selectedRowKeys: [],
  focusedRowKey: null,
  viewerHasTarget: false,
  runIsActive: false,
};

beforeEach(() => {
  window.location.hash = "";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  useCaseDialogs.setState({ open: null, deleteRunId: null, notice: "" });
});

describe("run form", () => {
  it("is invalid until a path is given, with Korean messages", () => {
    expect(validateRunForm(DEFAULT_RUN_FORM).root).toBe("증거 경로를 입력하세요.");
    expect(validateRunForm({ ...DEFAULT_RUN_FORM, root: "D:/e", maxExtractMb: "-1" }).maxExtractMb).toBe(
      "최대 추출 크기는 0 이상의 정수(MB)여야 합니다.",
    );
    expect(validateRunForm({ ...DEFAULT_RUN_FORM, root: "D:/e", partitionSector: "x" }).partitionSector).toBe(
      "파티션 시작 섹터는 0 이상의 정수여야 합니다.",
    );
    expect(validateRunForm({ ...DEFAULT_RUN_FORM, root: "D:/e", hideKnownGood: true }).hideKnownGood).toBe(
      "알려진 정상 해시 목록을 지정해야 숨길 수 있습니다.",
    );
    expect(Object.keys(validateRunForm({ ...DEFAULT_RUN_FORM, root: "D:/e" }))).toEqual([]);
  });

  it("builds the exact POST /api/runs body (only RunCreateRequest fields)", () => {
    const body = buildRunBody({
      ...DEFAULT_RUN_FORM,
      root: " D:/evidence/a.E01 ",
      mode: "seizure",
      inputKind: "e01-derived",
      maxExtractMb: "2",
      maxFileCount: "100",
      partitionSector: "2048",
      knownGoodFeeds: "a.txt\n\n b.txt \n",
      hideKnownGood: true,
      extract: true,
    });
    expect(body).toEqual({
      root: "D:/evidence/a.E01",
      mode: "seizure",
      input_kind: "e01-derived",
      output_dir: null,
      dry_run: false,
      read_only: true,
      overwrite: false,
      extract: true,
      max_extract_size_bytes: 2 * 1024 * 1024,
      max_file_count: 100,
      e01_partition_start_sector: 2048,
      known_good_hash_feeds: ["a.txt", "b.txt"],
      hide_known_good: true,
      wait: false,
    });
    for (const key of Object.keys(body)) expect(RUN_CREATE_FIELDS).toContain(key);
  });
});

describe("RunDialog", () => {
  it("keeps 실행 inert with a reason until valid, then POSTs and navigates", async () => {
    const { calls } = mockFetch({
      "POST /api/runs": { run_id: "new1", status: "queued" },
      "GET /api/collect/profiles": { profiles: ["intrusion"] },
    });
    const onClose = vi.fn();
    renderWithQuery(<RunDialog onClose={onClose} />);
    const submit = screen.getByRole("button", { name: "실행" });
    expect(submit.getAttribute("aria-disabled")).toBe("true");
    expect(submit.getAttribute("title")).toBe("증거 경로를 입력하세요.");
    fireEvent.click(submit);
    expect(calls.filter((c) => c.method === "POST")).toHaveLength(0);

    fireEvent.change(screen.getByLabelText(/증거 경로/), { target: { value: "D:/case/img.E01" } });
    fireEvent.change(screen.getByLabelText("모드"), { target: { value: "hacking" } });
    expect(submit.getAttribute("aria-disabled")).toBeNull();
    fireEvent.click(submit);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    const post = calls.find((c) => c.url === "/api/runs");
    expect(post?.method).toBe("POST");
    expect(post?.body).toEqual({
      root: "D:/case/img.E01",
      mode: "hacking",
      input_kind: null,
      output_dir: null,
      dry_run: false,
      read_only: true,
      overwrite: false,
      extract: false,
      max_extract_size_bytes: 0,
      max_file_count: 0,
      e01_partition_start_sector: null,
      known_good_hash_feeds: [],
      hide_known_good: false,
      wait: false,
    });
    expect(window.location.hash).toBe("#/case/new1/intake");
  });

  it("does not start while the output folder cannot be used, and says why beside the field", async () => {
    const reason = "출력 폴더가 증거 폴더 안에 있습니다. 다른 폴더를 지정하세요.";
    const { calls } = mockFetch({
      "POST /api/run-output-check": (call: RecordedCall) =>
        (call.body as { output_dir: string | null }).output_dir === "D:/ev/out"
          ? { output_dir: "D:/ev/out", level: "block", message: reason, writable: false }
          : { output_dir: "D:/out", level: "ok", message: "결과를 저장할 수 있습니다.", writable: true },
      "POST /api/runs": { run_id: "new1", status: "queued" },
    });
    const onClose = vi.fn();
    renderWithQuery(<RunDialog onClose={onClose} />);
    fireEvent.change(screen.getByLabelText(/증거 경로/), { target: { value: "D:/ev" } });
    const field = screen.getByRole("textbox", { name: /출력 폴더/ });
    fireEvent.change(field, { target: { value: "D:/ev/out" } });
    const submit = screen.getByRole("button", { name: "실행" });
    fireEvent.click(submit);
    const message = await screen.findByText(reason);
    expect(field.getAttribute("aria-describedby")).toBe(message.id);
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(submit.getAttribute("aria-disabled")).toBe("true");
    expect(calls.some((c) => c.url === "/api/runs")).toBe(false);
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.change(field, { target: { value: "D:/out" } });
    await screen.findByText("결과를 저장할 수 있습니다.");
    fireEvent.click(submit);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });

  it("browses the server filesystem and picks a path", async () => {
    const { calls } = mockFetch({
      "GET /api/browse": {
        path: "/ev",
        parent: "/",
        home: "/home",
        separator: "/",
        roots: [],
        entries: [{ name: "disk.E01", path: "/ev/disk.E01", kind: "file", evidence_candidate: true }],
        entry_count: 1,
        truncated: false,
        hidden_count: 0,
      },
    });
    renderWithQuery(<RunDialog onClose={() => undefined} />);
    fireEvent.click(screen.getByRole("button", { name: "찾아보기" }));
    fireEvent.click(await screen.findByRole("button", { name: /disk\.E01/ }));
    expect((screen.getByLabelText(/증거 경로/) as HTMLInputElement).value).toBe("/ev/disk.E01");
    // The 처리 그룹 preview loads on open too (R4 V1); the browse call is the only other one.
    expect(calls.filter((c) => !c.url.startsWith("/api/run-plan/preview"))[0]?.url).toBe("/api/browse");
  });

  it("hunt4 #3: a second 실행 while the output check is still out starts no second run", async () => {
    const { calls, fetchMock } = mockFetch({
      "POST /api/run-output-check": { output_dir: null, level: "ok", message: "", writable: true },
      "POST /api/runs": { run_id: "new1", status: "queued" },
    });
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes("/api/run-output-check")) await gate;
      return fetchMock(input, init);
    });
    const onClose = vi.fn();
    renderWithQuery(<RunDialog onClose={onClose} />);
    fireEvent.change(screen.getByLabelText(/증거 경로/), { target: { value: "D:/case/img.E01" } });
    const submit = screen.getByRole("button", { name: "실행" });
    fireEvent.click(submit);
    await waitFor(() => expect(submit.getAttribute("aria-disabled")).toBe("true"));
    expect(submit.getAttribute("title")).toBe("처리 중입니다");
    fireEvent.click(submit);
    fireEvent.submit(submit.closest("form") as HTMLFormElement);
    release();
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(calls.filter((c) => c.url === "/api/runs")).toHaveLength(1);
  });
});

describe("ImportDialog", () => {
  it("requires a folder and posts { output_dir }", async () => {
    const { calls } = mockFetch({ "POST /api/runs/import": { run_id: "imp1", status: "completed" } });
    renderWithQuery(<ImportDialog onClose={() => undefined} />);
    const submit = screen.getByRole("button", { name: "불러오기" });
    expect(submit.getAttribute("aria-disabled")).toBe("true");
    fireEvent.change(screen.getByRole("textbox", { name: /출력 폴더/ }), {
      target: { value: "D:/out/run1" },
    });
    fireEvent.click(submit);
    await waitFor(() => expect(window.location.hash).toBe("#/case/imp1/intake"));
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ output_dir: "D:/out/run1" });
  });
});

describe("DeleteCaseDialog", () => {
  it("closes after DELETE answers 204 with a JSON content type and no body", async () => {
    const { calls } = mockFetch({
      "DELETE /api/runs/r9": new Response(null, {
        status: 204,
        headers: { "content-type": "application/json" },
      }),
    });
    const onClose = vi.fn();
    renderWithQuery(<DeleteCaseDialog runId="r9" currentRunId="r9" onClose={onClose} />);
    expect(calls).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "삭제" }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(calls[0]).toMatchObject({ method: "DELETE", url: "/api/runs/r9" });
  });
});

describe("RemoveCaseDialog", () => {
  const item = {
    case_id: "case-1",
    case_number: "2026-001",
    name: "합성",
    note_count: 2,
    evidence: [
      {
        citation_id: "E1",
        evidence_number: "1",
        display_name: "disk",
        path: "D:/evidence/disk.e01",
        runs: [{ run_id: "r1", exists: true, status: "completed", output_dir: "D:/out/run1" }],
      },
    ],
  };

  it("names the evidence and result folders that stay, then removes only the case", async () => {
    const { calls } = mockFetch({
      "GET /api/cases": { cases: [item] },
      "DELETE /api/cases/case-1": { command: "case.remove" },
    });
    const onClose = vi.fn();
    renderWithQuery(<RemoveCaseDialog caseId="case-1" onClose={onClose} />);
    const kept = await screen.findByTestId("case-kept");
    expect(kept.textContent).toContain("D:/evidence/disk.e01");
    expect(kept.textContent).toContain("D:/out/run1");
    expect(calls.filter((call) => call.method === "DELETE")).toHaveLength(0);
    fireEvent.click(screen.getByTestId("case-remove-confirm"));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    const deleted = calls.filter((call) => call.method === "DELETE").map((call) => call.url);
    expect(deleted).toHaveLength(1);
    expect(deleted[0]).toMatch(/^\/api\/cases\/case-1/);
  });

  it("offers it per case in the picker, not while one of its runs is going", async () => {
    const active = {
      ...item,
      case_id: "case-2",
      case_number: "2026-002",
      evidence: [{ ...item.evidence[0], runs: [{ run_id: "r2", exists: true, status: "running" }] }],
    };
    mockFetch({ "GET /api/cases": { cases: [item, active] }, "GET /api/runs": { runs: [] } });
    renderWithQuery(<CasePicker currentRunId={null} onClose={() => undefined} />);
    const free = await screen.findByRole("button", { name: "케이스 2026-001 지우기" });
    expect(free.getAttribute("aria-disabled")).toBeNull();
    const busy = screen.getByRole("button", { name: "케이스 2026-002 지우기" });
    expect(busy.getAttribute("aria-disabled")).toBe("true");
    fireEvent.click(free);
    expect(useCaseDialogs.getState()).toMatchObject({ open: "case-remove", target: { caseId: "case-1" } });
  });
});

describe("ReportDialog / export commands", () => {
  const review = (candidates: number) => ({
    run_id: "r1",
    database: "/o/case.db",
    case_id: "run-r1",
    exists: true,
    by_status: {},
    include_in_report: candidates,
    case_json: { bookmarks: 0, include_in_report: 0 },
    report_candidates: candidates,
  });

  it("says why the report cannot be exported with 보고서 포함 0건", async () => {
    mockFetch({ "GET /api/runs/r1/review-counts": review(0) });
    renderWithQuery(<ReportDialog runId="r1" runIsActive={false} onClose={() => undefined} />);
    await screen.findByText("보고서 포함 0건");
    const submit = screen.getByRole("button", { name: "내보내기" });
    await waitFor(() => expect(submit.getAttribute("aria-disabled")).toBe("true"));
    expect(submit.getAttribute("title")).toBe(NO_CANDIDATES_REASON);
    expect(screen.getAllByTestId("disabled-reason")).toHaveLength(1);
  });

  it("creates the case report then downloads the chosen format", async () => {
    const { calls } = mockFetch({
      "GET /api/runs/r1/review-counts": review(3),
      "POST /api/runs/r1/case-report": { report_path: "/o/r.md", exports: {} },
      "GET /api/runs/r1/case-report/file/docx": new Response("x", {
        status: 200,
        headers: { "content-disposition": 'attachment; filename="r.docx"' },
      }),
    });
    URL.createObjectURL = vi.fn(() => "blob:x");
    URL.revokeObjectURL = vi.fn();
    setReviewer("홍길동");
    const onClose = vi.fn();
    renderWithQuery(<ReportDialog runId="r1" runIsActive={false} onClose={onClose} />);
    await screen.findByText("보고서 포함 3건");
    fireEvent.change(screen.getByLabelText("파일 형식"), { target: { value: "docx" } });
    fireEvent.change(screen.getByLabelText(/보고서 제목/), { target: { value: "최종" } });
    expect((screen.getByLabelText(/분석관/) as HTMLInputElement).value).toBe("홍길동");
    fireEvent.click(screen.getByRole("button", { name: "내보내기" }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith("/case-report/file/docx"))).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      template: "legal-handoff",
      title: "최종",
      case_number: null,
      investigator: "홍길동",
      include_all: false,
      max_items: 5000,
    });
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
    setReviewer("");
  });

  it("names the examiner of the case notes before the reviewer, and stays open when the export fails", async () => {
    mockFetch({
      "GET /api/runs/r1/review-counts": review(1),
      "GET /api/runs/r1/case-notes": { examiner: "김분석", summary: "" },
      "GET /api/whoami": { actor: "서버 이름", source: "env" },
      "POST /api/runs/r1/case-report": new Response(JSON.stringify({ detail: "디스크 공간 부족" }), {
        status: 500,
      }),
    });
    const onClose = vi.fn();
    renderWithQuery(<ReportDialog runId="r1" runIsActive={false} onClose={onClose} />);
    const name = (await screen.findByLabelText(/분석관/)) as HTMLInputElement;
    await waitFor(() => expect(name.value).toBe("김분석"));
    fireEvent.change(name, { target: { value: "" } });
    expect(name.value).toBe("");
    fireEvent.click(screen.getByRole("button", { name: "내보내기" }));
    await screen.findByText(/디스크 공간 부족/);
    expect(onClose).not.toHaveBeenCalled();
  });

  it("offers the 감정서 template with the limits the server states and sends its own fields", async () => {
    const template = (id: string, name: string, limit: string) => ({
      id,
      name,
      scope: `${name} 내용`,
      limits: [limit],
    });
    const { calls } = mockFetch({
      "GET /api/runs/r1/review-counts": review(1),
      "GET /api/case-report/templates": {
        templates: [
          template("legal-handoff", "법률 검토용", "검토용 초안"),
          template("korean-expert", "감정서 초안", "서명 전에는 효력 없음"),
        ],
      },
      "POST /api/runs/r1/case-report": { report_path: "/o/r.md", exports: {} },
      "GET /api/runs/r1/case-report/file/pdf": new Response("x", { status: 200 }),
    });
    URL.createObjectURL = vi.fn(() => "blob:x");
    URL.revokeObjectURL = vi.fn();
    renderWithQuery(<ReportDialog runId="r1" runIsActive={false} onClose={() => undefined} />);
    await screen.findByText("검토용 초안");
    fireEvent.change(screen.getByLabelText(/의뢰처/), { target: { value: "합성 의뢰인" } });
    expect(screen.getByLabelText(/소속/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("보고서 양식"), { target: { value: "korean-expert" } });
    expect(screen.getByTestId("report-template-limits").textContent).toContain("서명 전에는 효력 없음");
    fireEvent.change(screen.getByLabelText(/감정 기관/), { target: { value: "합성 기관" } });
    fireEvent.click(screen.getByRole("button", { name: "내보내기" }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith("/case-report/file/pdf"))).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({
      template: "korean-expert",
      organization: "합성 기관",
      requester: "합성 의뢰인",
    });
  });

  it("export commands carry the same disabled reasons", () => {
    const withZero = buildCaseCommands({ reportCandidates: 0 });
    const reason = (id: string, over = {}) =>
      withZero.find((c) => c.id === id)?.disabledReason?.({ ...ctx, ...over });
    // The three gated exports share one reason, and that reason names the key that lifts it.
    expect(reason("export.open")).toBe(NO_CANDIDATES_REASON);
    expect(reason("export.open")).toContain("Shift R");
    expect(reason("export.reviewer-bundle")).toBe(NO_CANDIDATES_REASON);
    expect(reason("export.submission-manifest")).toBe(NO_CANDIDATES_REASON);
    expect(reason("export.validation-package")).toBeUndefined();
    expect(reason("export.open", { runId: null })).toBe("열린 케이스가 없습니다");
    expect(
      buildCaseCommands({ reportCandidates: 2 })
        .find((c) => c.id === "export.open")
        ?.disabledReason?.(ctx),
    ).toBeUndefined();
  });
});

describe("case / search commands", () => {
  const commands = buildCaseCommands({ reportCandidates: 1 });
  const find = (id: string) => commands.find((c) => c.id === id);

  it("registers every action id", () => {
    expect(commands.map((c) => c.id).sort()).toEqual(
      [
        "case.create",
        "case.delete",
        "case.edit",
        "case.evidence.add",
        "case.import",
        "case.link",
        "case.run",
        "case.run.add",
        "case.sample",
        "case.switch",
        "export.artifact-export",
        "export.open",
        "export.reviewer-bundle",
        "export.submission-manifest",
        "export.validation-package",
        "search.options",
        "search.save",
      ].sort(),
    );
  });

  it("new work can be given while a run is active: the server takes it in turn", () => {
    for (const id of ["case.create", "case.run", "case.import", "case.sample"]) {
      expect(find(id)?.disabledReason?.({ ...ctx, runIsActive: true })).toBeUndefined();
    }
  });

  it("delete and search options need an open case", () => {
    expect(find("case.delete")?.disabledReason?.({ ...ctx, runId: null })).toBe("열린 케이스가 없습니다");
    expect(find("search.options")?.disabledReason?.({ ...ctx, runId: null })).toBe("열린 케이스가 없습니다");
    expect(find("search.save")?.disabledReason?.(ctx)).toBe("저장할 검색어가 없습니다");
  });

  it("case.run opens the run dialog", () => {
    find("case.run")?.run(ctx);
    expect(useCaseDialogs.getState().open).toBe("run");
  });
});

describe("search options", () => {
  it("serialises to the /search query parameters", () => {
    const qs = searchQueryString(["a", "b"], {
      ...DEFAULT_SEARCH_OPTIONS,
      mode: "fuzzy",
      sources: ["documents"],
      extensions: ["pdf"],
      pathContains: " Users ",
      proximityWindow: 5,
      hideKnownGood: true,
      keywordPacks: ["pii"],
      ocr: false,
    });
    const params = new URLSearchParams(qs);
    expect(params.getAll("keyword")).toEqual(["a", "b"]);
    expect(params.get("search_mode")).toBe("fuzzy");
    expect(params.get("fuzzy_distance")).toBe("1");
    expect(params.getAll("source")).toEqual(["documents"]);
    expect(params.getAll("extension")).toEqual(["pdf"]);
    expect(params.get("path_contains")).toBe("Users");
    expect(params.get("proximity_window")).toBe("5");
    expect(params.get("hide_known_good")).toBe("true");
    expect(params.getAll("keyword_pack")).toEqual(["pii"]);
    expect(params.get("ocr")).toBe("false");
  });
});
