import { cleanup, configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { HashList } from "../../api/hashLists";
import { DEFAULT_SEARCH_OPTIONS } from "../../api/keywordPacks";
import { resetAppStore, useAppStore } from "../../state/store";
import { buildCaseCommands } from "../case/commands";
import { useCaseDialogs } from "../case/dialogs";
import { SearchOptionsButton } from "../case/SearchOptionsPopover";
import { useSearchState } from "../case/searchState";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { HashListsDialog } from "./HashListsDialog";
import { SearchWorkspace } from "./SearchWorkspace";

configure({ asyncUtilTimeout: 5000 });

const GOOD: HashList = {
  id: "hs-00000000000a",
  name: "NSRL 일부",
  label: "known-good",
  count: 1200,
  count_by_algorithm: { md5: 600, sha1: 600 },
  format: "nsrl-rds-csv",
  created_at: "2026-12-01T03:00:00+00:00",
  uploaded_by: "김분석",
  rejected_count: 2,
};
const WANTED: HashList = {
  id: "hs-00000000000b",
  name: "유출 문서",
  label: "custom",
  count: 1,
  count_by_algorithm: { sha256: 1 },
  format: "text",
  created_at: "2026-12-02T03:00:00+00:00",
  uploaded_by: "local-user",
  rejected_count: 0,
};

type Handler = (url: URL, init: RequestInit | undefined) => Response | Promise<Response>;

function serve(stored: HashList[], onWrite?: Handler) {
  const lists = [...stored];
  const calls = installFetch({
    "/api/hash-sets": (url, init) => {
      const method = init?.method ?? "GET";
      if (method === "GET") return jsonResponse({ hash_sets: lists });
      const answer = onWrite?.(url, init);
      if (answer) return answer;
      lists.splice(
        lists.findIndex((list) => url.pathname.endsWith(list.id)),
        1,
      );
      return new Response(null, { status: 204 });
    },
    "/files": () =>
      jsonResponse({
        candidates: [],
        summary: { candidate_count: 9, inventory_count: 5, hashed_candidate_count: 2 },
      }),
    "/search/index": () => jsonResponse({ status: "ready", doc_count: 10, building: null }),
    "/search/count": () => jsonResponse({ items: [{ count: 3, count_exact: true, by_domain: {} }] }),
  });
  return { calls, lists };
}

const mount = (runId: string | null = "r1") => {
  const onClose = vi.fn();
  renderWithClient(<HashListsDialog runId={runId} onClose={onClose} />);
  return onClose;
};
const button = (name: string | RegExp) => screen.findByRole("button", { name });

async function fillForm(file: File, kind: RegExp) {
  fireEvent.click(await button("해시 목록 올리기"));
  const form = screen.getByRole("form", { name: "해시 목록 올리기" });
  fireEvent.change(within(form).getByLabelText("올릴 파일"), { target: { files: [file] } });
  fireEvent.click(within(form).getByRole("radio", { name: kind }));
  fireEvent.click(within(form).getByRole("button", { name: "올리기" }));
}

beforeEach(() => {
  window.localStorage.clear();
  window.history.replaceState(null, "", "/v2/");
  resetAppStore({ route: { runId: "r1", collection: "files" } });
  useSearchState.setState({
    runId: null,
    keywords: [],
    options: DEFAULT_SEARCH_OPTIONS,
    popoverOpen: false,
    recent: {},
  });
});
afterEach(() => {
  cleanup();
  useCaseDialogs.getState().close();
  vi.unstubAllGlobals();
});

describe("해시 목록: the stored lists", () => {
  it("shows kind, counts, format, uploader and the lines a list is missing", async () => {
    serve([GOOD, WANTED]);
    mount();
    const good = (await screen.findByRole("rowheader", { name: "NSRL 일부" })).closest("tr");
    expect(good?.textContent).toContain("알려진 정상 목록");
    expect(good?.textContent).toContain("MD5 600개, SHA-1 600개");
    expect(good?.textContent).toContain("일부만 읽음 (빠진 줄 2개)");
    expect(good?.textContent).toContain("NSRL");
    expect(good?.textContent).toContain("김분석");
    const wanted = screen.getByRole("rowheader", { name: "유출 문서" }).closest("tr");
    expect(wanted?.textContent).toContain("찾는 목록");
    expect(wanted?.textContent).toContain("이름 없음");
    expect(wanted?.textContent).not.toContain("일부만 읽음");
    await waitFor(() =>
      expect(screen.getByTestId("hash-coverage").textContent).toContain("파일 목록 14개 중 12개"),
    );
  });

  it("says that there is no list", async () => {
    serve([]);
    mount();
    expect(await screen.findByText(/올린 해시 목록이 없습니다/)).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("a failed list can be asked for again", async () => {
    let broken = true;
    installFetch({
      "/api/hash-sets": () =>
        broken
          ? jsonResponse({ detail: "디스크를 읽지 못했습니다" }, 500)
          : jsonResponse({ hash_sets: [WANTED] }),
      "/files": () => jsonResponse({}),
    });
    mount();
    expect(await screen.findByText(/해시 목록을 불러오지 못했습니다. 디스크를 읽지 못했습니다/)).toBeTruthy();
    expect(screen.queryByText(/올린 해시 목록이 없습니다/)).toBeNull();
    broken = false;
    fireEvent.click(await button("다시 시도"));
    expect(await screen.findByRole("rowheader", { name: "유출 문서" })).toBeTruthy();
  });

  it("deletes after a confirmation and stops hiding with the list", async () => {
    const { calls } = serve([GOOD, WANTED]);
    useSearchState.getState().patchOptions({ hideHashLists: [GOOD.id] });
    mount();
    const opener = await button("NSRL 일부 목록 지우기");
    opener.focus();
    fireEvent.click(opener);
    expect(document.activeElement?.textContent).toBe("취소");
    fireEvent.keyDown(document.activeElement as Element, { key: "Escape" });
    expect(document.activeElement).toBe(opener);
    expect(calls.some((call) => call.method === "DELETE")).toBe(false);

    fireEvent.click(opener);
    const confirm = screen.getByRole("group", { name: "해시 목록 지우기 확인" });
    fireEvent.click(within(confirm).getByRole("button", { name: "지우기" }));
    await waitFor(() => expect(screen.queryByRole("rowheader", { name: "NSRL 일부" })).toBeNull());
    expect(calls.filter((call) => call.method === "DELETE").map((call) => call.url)).toEqual([
      `/api/hash-sets/${GOOD.id}`,
    ]);
    expect(useSearchState.getState().options.hideHashLists).toEqual([]);
  });
});

describe("해시 목록 올리기", () => {
  const file = new File(["x"], "유출 목록.csv", { type: "text/csv" });

  it("sends the chosen kind and names the lines that were left out", async () => {
    const { calls } = serve([], () =>
      jsonResponse(
        {
          ...WANTED,
          count_by_algorithm: { md5: 2 },
          rejected_count: 101,
          rejected_lines: [{ line: 3, reason: "해시가 없습니다", text: "빈 줄 아님" }],
        },
        201,
      ),
    );
    mount();
    await fillForm(file, /^찾는 목록/);
    const result = await screen.findByTestId("hash-upload-result");
    const sent = new URL(calls.find((call) => call.method === "POST")?.url ?? "", "http://x").searchParams;
    expect(Object.fromEntries(sent)).toEqual({
      name: "유출 목록",
      label: "custom",
      filename: "유출 목록.csv",
    });
    expect(document.activeElement).toBe(result);
    expect(result.textContent).toContain("일부만 읽음");
    expect(result.textContent).toContain("MD5 2개 · 형식: 텍스트");
    expect(within(result).getByText("목록에 넣지 못한 줄 101개").closest("details")?.open).toBe(false);
    expect(result.textContent).toContain("처음 1줄만 보여 줍니다");
    expect(
      within(result).getByRole("row", { name: "3 해시가 없습니다 빈 줄 아님", hidden: true }),
    ).toBeTruthy();
  });

  it("does not send anything until file, name and kind are given", async () => {
    const { calls } = serve([]);
    mount();
    fireEvent.click(await button("해시 목록 올리기"));
    const send = screen.getByRole("button", { name: "올리기" });
    expect(send.title).toBe("파일을 고르세요");
    fireEvent.change(screen.getByLabelText("올릴 파일"), { target: { files: [file] } });
    expect(send.title).toBe("목록 종류를 고르세요");
    fireEvent.click(send);
    expect(calls.some((call) => call.method === "POST")).toBe(false);
  });

  it.each([
    ["해시 세트에 유효한 해시가 없습니다", 400, /해시를 찾지 못했습니다/],
    ["해시 세트 파일이 텍스트가 아닙니다", 400, /텍스트 파일이 아닙니다/],
    ["해시 세트 파일이 너무 큽니다(최대 50 MB)", 413, /파일이 너무 큽니다/],
  ])("explains %s and keeps the form", async (detail, status, text) => {
    serve([], () => jsonResponse({ detail }, status));
    mount();
    await fillForm(file, /^알려진 정상 목록/);
    expect(await screen.findByText(text)).toBeTruthy();
    expect((screen.getByLabelText("목록 이름") as HTMLInputElement).value).toBe("유출 목록");
    expect(screen.queryByTestId("hash-upload-result")).toBeNull();
  });

  it("refuses a file over 50 MB without sending it", async () => {
    const { calls } = serve([]);
    const large = new File(["x"], "큰 파일.txt");
    Object.defineProperty(large, "size", { value: 50 * 1024 * 1024 + 1 });
    mount();
    await fillForm(large, /^찾는 목록/);
    expect(await screen.findByText(/파일이 너무 큽니다/)).toBeTruthy();
    expect(calls.some((call) => call.method === "POST")).toBe(false);
  });
});

describe("a list in the search", () => {
  it("a 찾는 목록 searches the whole run: options that narrow the search go, hidden lists stay", async () => {
    serve([GOOD, WANTED]);
    useSearchState
      .getState()
      .patchOptions({ mode: "regex", pathContains: "Users", hideHashLists: [GOOD.id] });
    const onClose = mount();
    fireEvent.click(await button("유출 문서 목록으로 찾기"));
    expect(useAppStore.getState().route).toMatchObject({ collection: "search", q: `hashset:${WANTED.id}` });
    expect(useSearchState.getState().options).toEqual({
      ...DEFAULT_SEARCH_OPTIONS,
      hideHashLists: [GOOD.id],
    });
    expect(onClose).toHaveBeenCalled();
  });

  it("without an open run neither searches nor hides", async () => {
    serve([GOOD, WANTED]);
    mount(null);
    const find = await button("유출 문서 목록으로 찾기");
    fireEvent.click(find);
    fireEvent.click(await button("NSRL 일부 목록의 파일을 검색에서 숨기기"));
    expect(find.getAttribute("aria-disabled")).toBe("true");
    expect(useAppStore.getState().route.collection).toBe("files");
    expect(useSearchState.getState().options.hideHashLists).toEqual([]);
  });

  it("the search names its lists, counts without the hidden files and can show them again", async () => {
    const { calls } = serve([GOOD, WANTED]);
    resetAppStore({ route: { runId: "r1", collection: "search", q: `hashset:${WANTED.id}` } });
    useSearchState.getState().patchOptions({ hideHashLists: [GOOD.id] });
    renderWithClient(
      <SearchWorkspace runId="r1">
        <p>grid</p>
      </SearchWorkspace>,
    );
    expect(
      await screen.findByRole("button", { name: "해시 목록: 유출 문서 3건", pressed: true }),
    ).toBeTruthy();
    expect(screen.getByText("숨김: NSRL 일부")).toBeTruthy();
    expect(screen.getByTestId("hash-coverage")).toBeTruthy();
    const countBodies = () =>
      calls.filter((call) => call.url.endsWith("/search/count")).map((call) => call.body);
    expect(countBodies()).toEqual([
      { terms: [{ q: `hashset:${WANTED.id}` }], options: { hide_hashsets: [GOOD.id] } },
    ]);
    fireEvent.click(screen.getByRole("button", { name: "NSRL 일부 목록 숨기기 끄기" }));
    await waitFor(() => expect(countBodies()).toHaveLength(2));
    expect(countBodies()[1]).toEqual({ terms: [{ q: `hashset:${WANTED.id}` }] });
    expect(screen.queryByText("숨김: NSRL 일부")).toBeNull();
  });
});

describe("ways to the dialog", () => {
  it("opens from the palette command without an open case", () => {
    const command = buildCaseCommands({ reportCandidates: 0 }).find((item) => item.label === "해시 목록…");
    expect(command?.disabledReason).toBeUndefined();
    void command?.run({} as Parameters<NonNullable<typeof command>["run"]>[0]);
    expect(useCaseDialogs.getState().open).toBe("hash-lists");
  });

  it("opens from the search options, which close and take the focus back first", async () => {
    installFetch({
      "/keyword-packs": () => jsonResponse({ packs: [] }),
      "/question-packs": () => jsonResponse({ categories: [], packs: [] }),
    });
    renderWithClient(<SearchOptionsButton runId="r1" />);
    fireEvent.click(screen.getByRole("button", { name: "검색 옵션" }));
    fireEvent.click(await button("해시 목록 열기…"));
    expect(useCaseDialogs.getState().open).toBe("hash-lists");
    expect(screen.queryByRole("dialog", { name: "검색 옵션" })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "검색 옵션" }));
  });
});
