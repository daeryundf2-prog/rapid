import { act, cleanup, fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { EMPTY_ROUTE, parseHash, serializeRoute } from "../../router";
import { useAppStore } from "../../state/store";
import { useGridLocalStore, useRoute } from "../grid/adapter";
import { COLLECTIONS, presetColumnIds } from "../grid/columns";
import { setAxiomMode } from "../grid/columns/axiom";
import { makeRef, makeRow } from "../grid/columns/common";
import { displayText } from "../grid/gridUtils";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { FilterBar } from "./FilterBar";
import {
  activeChips,
  applyClientFilters,
  applyFiltersToQuery,
  EMPTY_FILTERS,
  type FilterState,
  filtersFromRoute,
  filtersToRoutePatch,
  partitionFilters,
  removeChip,
} from "./filterModel";
import { FILTER_EVENT, openList, setTimeRange, useFilterStore } from "./filterStore";

function row(over: Partial<GridRow> & { title: string }, fields: Record<string, unknown> = {}): GridRow {
  return makeRow(makeRef("files", `/candidates/${over.title}`), over, fields);
}

const HASH = "#/case/r1/files";

/** WHY: Only the timeline listing filters the same timestamp population as the case quick ranges. */
function onTimeline() {
  window.location.hash = "#/case/r1/timeline";
  useAppStore.setState({ route: parseHash("#/case/r1/timeline") });
}

beforeEach(() => {
  window.location.hash = HASH;
  useAppStore.setState({ route: parseHash(HASH) });
  useFilterStore.setState({ filters: EMPTY_FILTERS, report: null });
  installFetch({
    "timeline-histogram": () =>
      jsonResponse({
        total_events: 3,
        parsed_events: 3,
        unparsed_events: 0,
        bucket_seconds: 3600,
        bucket_count: 1,
        range_start: "2026-01-05T00:00:00Z",
        range_end: "2026-01-05T01:00:00Z",
        sources: [{ name: "artifacts", count: 3 }],
        buckets: [{ index: 0, start: "2026-01-05T00:00:00Z", end: "2026-01-05T01:00:00Z", count: 3 }],
      }),
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

describe("URL round trip", () => {
  it("serialises and parses every filter param", () => {
    const hash = serializeRoute({
      runId: "r1",
      collection: "files",
      q: "a b",
      from: "2026-01-01T00:00",
      to: "2026-01-02T00:00",
      statuses: ["relevant", "needs-review"],
      types: ["eventlog", "a,b"],
      ext: ["docx"],
      path: "C:/Users",
    });
    expect(hash).toContain("status=relevant,needs-review");
    const back = parseHash(hash);
    expect(back.types).toEqual(["eventlog", "a,b"]);
    expect(back.statuses).toEqual(["relevant", "needs-review"]);
    expect(back.path).toBe("C:/Users");
    expect(filtersToRoutePatch(filtersFromRoute(back)).from).toBe("2026-01-01T00:00");
  });

  it("store writes the route and follows it", () => {
    act(() => useFilterStore.getState().patchFilters({ types: ["evtx"], ext: [".DOCX"] }));
    expect(useAppStore.getState().route.types).toEqual(["evtx"]);
    expect(useAppStore.getState().route.ext).toEqual(["docx"]);
    expect(window.location.hash).toContain("types=evtx");
    act(() => useAppStore.getState().patchRoute({ types: undefined, ext: undefined }, { replace: true }));
    expect(useFilterStore.getState().filters.types).toEqual([]);
  });
});

describe("histogram event and setTimeRange", () => {
  it("rapidtriage:filter sets and clears the range", () => {
    window.dispatchEvent(
      new CustomEvent(FILTER_EVENT, { detail: { from: "2026-02-01T00:00:00Z", to: "2026-02-02T00:00:00Z" } }),
    );
    expect(useFilterStore.getState().filters.from).toBe("2026-02-01T00:00:00Z");
    expect(useAppStore.getState().route.to).toBe("2026-02-02T00:00:00Z");
    window.dispatchEvent(new CustomEvent(FILTER_EVENT, { detail: {} }));
    expect(useFilterStore.getState().filters.from).toBeUndefined();
    setTimeRange("2026-03-01T00:00", "2026-03-02T00:00");
    expect(useFilterStore.getState().filters.to).toBe("2026-03-02T00:00");
  });
});

describe("server vs client partition", () => {
  const f = (over: Partial<FilterState>): FilterState => ({ ...EMPTY_FILTERS, ...over });

  it("artifacts: path and types go to the API (artifact_type=, plan analysis-workbench-p1 U-P1-5)", () => {
    const plan = partitionFilters(
      { id: "artifacts" },
      f({ path: "Users", types: ["web-server-log", "webshell-source-candidate"], tags: ["x"] }),
    );
    expect(plan.server).toEqual({
      path: "Users",
      artifactTypes: ["web-server-log", "webshell-source-candidate"],
    });
    expect(plan.serverLabels).toEqual(["유형", "경로"]);
    expect(plan.clientLabels).toEqual(["태그"]);
    const q = applyFiltersToQuery(
      { ref: { id: "artifacts", kind: "windows-system" }, offset: 0, limit: 250 },
      f({ path: "Users", types: ["web-server-log"] }),
    );
    expect(q.pathContains).toBe("Users");
    expect(q.artifactTypes).toEqual(["web-server-log"]);
    // The kind stays the routed one: a type is not a kind.
    expect(q.ref.kind).toBe("windows-system");
  });

  it("search: extension is server-side; timeline: time range is server-side (r4 row conditions)", () => {
    expect(partitionFilters({ id: "search" }, f({ ext: ["pdf"] })).server.extension).toEqual(["pdf"]);
    const t = partitionFilters({ id: "timeline" }, f({ from: "2026-01-01T00:00", ext: ["pdf"] }));
    expect(t.serverLabels).toEqual(["시간 범위"]);
    expect(t.clientLabels).toEqual(["확장자"]);
    expect(t.server.conditions?.from).toBe(new Date(Date.parse("2026-01-01T00:00")).toISOString());
    // Docs have no row-condition API: the range stays on the loaded rows.
    expect(partitionFilters({ id: "docs" }, f({ from: "2026-01-01T00:00" })).clientLabels).toEqual([
      "시간 범위",
    ]);
  });

  it("client predicate filters time, status, type, tag, ext and path", () => {
    const rows = [
      row({
        title: "a.docx",
        timestamp: "2026-01-05T00:00:00Z",
        reviewStatus: "relevant",
        artifactType: "doc",
        tags: ["t1"],
        sourcePath: "C:/Users/a.docx",
      }),
      row({
        title: "b.pdf",
        timestamp: "2026-03-05T00:00:00Z",
        reviewStatus: "excluded",
        artifactType: "pdf",
        tags: [],
        sourcePath: "D:/b.pdf",
      }),
      row({ title: "c", timestamp: null }),
    ];
    const out = (s: Partial<FilterState>) => applyClientFilters(rows, f(s)).map((r) => r.title);
    expect(out({ from: "2026-01-01T00:00:00Z", to: "2026-02-01T00:00:00Z" })).toEqual(["a.docx"]);
    expect(out({ statuses: ["excluded"] })).toEqual(["b.pdf"]);
    expect(out({ types: ["DOC"] })).toEqual(["a.docx"]);
    expect(out({ tags: ["t1"] })).toEqual(["a.docx"]);
    expect(out({ ext: ["pdf"] })).toEqual(["b.pdf"]);
    expect(out({ path: "users" })).toEqual(["a.docx"]);
    expect(out({})).toHaveLength(3);
  });
});

describe("chips", () => {
  it("lists active filters and removes one at a time", () => {
    const filters: FilterState = {
      ...EMPTY_FILTERS,
      statuses: ["relevant"],
      ext: ["pdf", "docx"],
      path: "x",
    };
    const chips = activeChips(filters, (s) => s);
    expect(chips.map((c) => c.label)).toEqual(["상태 relevant", "확장자 .pdf", "확장자 .docx", "경로 x"]);
    const next = removeChip(filters, chips[1] as (typeof chips)[number]);
    expect(next.ext).toEqual(["docx"]);
  });

  it("FilterBar adds a status chip, removes it, and resets", async () => {
    onTimeline();
    renderWithClient(
      <FilterBar filterRef={{ current: null }} query="" onQuery={() => {}} onReturnToGrid={() => {}} />,
    );
    fireEvent.click(screen.getByRole("button", { name: /^조건/ }));
    fireEvent.click(screen.getByRole("button", { name: "상태 필터: 재검토" }));
    expect(useFilterStore.getState().filters.statuses).toEqual(["needs-review"]);
    fireEvent.click(screen.getByRole("button", { name: /상태 재검토 조건 제거/ }));
    expect(useFilterStore.getState().filters.statuses).toEqual([]);
    fireEvent.click(await screen.findByRole("button", { name: /^사건 전체/ }));
    expect(useFilterStore.getState().filters.from).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "조건 지우기" }));
    expect(useFilterStore.getState().filters.from).toBeUndefined();
  });
});

describe("the types a list consists of", () => {
  it("are no condition until the user changes them, and 조건 지우기 keeps the list", () => {
    openList({
      ...EMPTY_ROUTE,
      runId: "r1",
      collection: "artifacts",
      types: ["browser-download", "zone-identifier"],
    });
    renderWithClient(
      <FilterBar filterRef={{ current: null }} query="" onQuery={() => {}} onReturnToGrid={() => {}} />,
    );
    expect(screen.queryByRole("button", { name: "조건 지우기" })).toBeNull();
    expect(screen.queryByRole("list", { name: "적용된 조건" })).toBeNull();
    act(() => useFilterStore.getState().patchFilters({ path: "Users" }));
    fireEvent.click(screen.getByRole("button", { name: "조건 지우기" }));
    expect(useFilterStore.getState().filters.path).toBe("");
    expect(useFilterStore.getState().filters.types).toHaveLength(2);
    act(() => useFilterStore.getState().patchFilters({ types: ["browser-download"] }));
    expect(screen.getByRole("list", { name: "적용된 조건" }).textContent).toContain("유형");
  });
});

describe("조건 줄 (visual-polish S1/S2, viewer-families U-F1)", () => {
  const bar = (props: Partial<Parameters<typeof FilterBar>[0]> = {}) =>
    renderWithClient(
      <FilterBar
        filterRef={{ current: null }}
        query=""
        onQuery={() => {}}
        onReturnToGrid={() => {}}
        {...props}
      />,
    );

  it("applies typed text on time while the list around it keeps updating", () => {
    vi.useFakeTimers();
    onTestFinished(() => {
      vi.useRealTimers();
      act(() => {
        useGridLocalStore.getState().setRoute({ q: "" });
        useFilterStore.getState().patchFilters({ path: "" });
      });
    });
    const List = () => {
      const route = useRoute();
      useGridLocalStore((s) => s.focusedRowKey);
      return (
        <FilterBar
          filterRef={{ current: null }}
          query={route.q}
          onQuery={route.setQuery}
          onReturnToGrid={() => {}}
        />
      );
    };
    renderWithClient(<List />);
    const typeWhileUpdating = (input: HTMLElement) => {
      fireEvent.change(input, { target: { value: "report" } });
      for (let step = 0; step < 3; step += 1) {
        act(() => useGridLocalStore.getState().setFocused(`${input.className}:${step}`));
        act(() => vi.advanceTimersByTime(100));
      }
    };
    typeWhileUpdating(screen.getByRole("searchbox"));
    expect(useGridLocalStore.getState().route.q).toBe("report");
    fireEvent.click(screen.getByTestId("filter-popover-button"));
    typeWhileUpdating(screen.getByLabelText("경로 포함"));
    expect(useFilterStore.getState().filters.path).toBe("report");
  });

  it("keeps every condition in the 필터 popover; applied ones show as chips on the one line", async () => {
    onTimeline();
    bar();
    const search = document.querySelector("search.filter-bar") as HTMLElement;
    // One line: search + 필터 button, no time inputs until the popover opens.
    expect(within(search).queryByLabelText("시작 시각")).toBeNull();
    const trigger = screen.getByRole("button", { name: /^조건/ });
    expect(trigger.getAttribute("aria-haspopup")).toBe("dialog");
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(trigger);
    const popover = screen.getByRole("dialog", { name: "조건" });
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
    expect(trigger.getAttribute("aria-controls")).toBe(popover.id);
    for (const group of ["시간 범위", "아티팩트 유형", "태그·상태"])
      expect(within(popover).getByRole("group", { name: group })).toBeTruthy();
    expect(within(popover).getByLabelText("시작 시각")).toBeTruthy();
    expect(within(popover).getByLabelText("종료 시각")).toBeTruthy();
    for (const field of ["태그", "확장자", "경로 포함"])
      expect(within(popover).getByLabelText(field)).toBeTruthy();
    fireEvent.click(within(popover).getByRole("button", { name: "상태 필터: 제외" }));
    fireEvent.click(await within(popover).findByRole("button", { name: /^사건 전체/ }));
    // The trigger counts the applied conditions; each is a removable chip.
    expect(trigger.textContent).toContain("2");
    const chips = screen.getByRole("list", { name: "적용된 조건" });
    expect(within(chips).getAllByRole("listitem")).toHaveLength(2);
  });

  it("types display-zone minutes, keeps precise existing bounds, and rejects a daylight-saving gap", () => {
    const exact = "2025-03-09T06:30:45.1234567Z";
    useAppStore.getState().patchRoute({ tz: "America/New_York", to: exact });
    bar();
    fireEvent.click(screen.getByTestId("filter-popover-button"));
    const start = screen.getByRole("textbox", { name: "시작 시각" });
    const end = screen.getByRole("textbox", { name: "종료 시각" }) as HTMLInputElement;
    expect(end.value).toBe("2025-03-09 01:30:45.1234567");
    fireEvent.focus(end);
    fireEvent.blur(end);
    expect(useAppStore.getState().route.to).toBe(exact);

    fireEvent.change(start, { target: { value: "2025-03-08 22:05" } });
    expect(useAppStore.getState().route.from).toBe("2025-03-09T03:05Z");
    for (const value of ["2025-03-09 02:30", "2025-02-30 00:00", "2025-03-08 15:01xyz"]) {
      fireEvent.change(start, { target: { value } });
      fireEvent.blur(start);
      expect(start.getAttribute("aria-invalid")).toBe("true");
      expect(useAppStore.getState().route.from).toBe("2025-03-09T03:05Z");
    }
    fireEvent.change(start, { target: { value: "" } });
    expect(useAppStore.getState().route.from).toBeUndefined();
    expect(useAppStore.getState().route.to).toBe(exact);
    fireEvent.click(screen.getByRole("button", { name: "종료 시각 달력" }));
    fireEvent.change(end, { target: { value: "2025-03-10T01:30" } });
    expect(useAppStore.getState().route.to).toBe("2025-03-10T05:30Z");
  });

  it("includes early rows in the start minute picked in the Seoul calendar", () => {
    useAppStore.getState().patchRoute({ tz: "Asia/Seoul", from: "2025-05-29T17:15:45.5Z" });
    bar();
    fireEvent.click(screen.getByTestId("filter-popover-button"));
    fireEvent.click(screen.getByRole("button", { name: "시작 시각 달력" }));
    const start = screen.getByLabelText("시작 시각") as HTMLInputElement;
    expect(start.value).toBe("2025-05-30T02:15");
    expect(useAppStore.getState().route.from).toBe("2025-05-29T17:15:45.5Z");
    fireEvent.change(start, { target: { value: "2025-05-30T03:00" } });
    const rows = [row({ title: "early", timestamp: "2025-05-29T18:00:10Z" })];
    expect(applyClientFilters(rows, useFilterStore.getState().filters, "Asia/Seoul")).toEqual(rows);
    expect(useAppStore.getState().route.from).toBe("2025-05-29T18:00Z");
  });

  it.each(["05", "06"])("keeps the %s UTC occurrence when editing a repeated New York minute", (hour) => {
    useAppStore.getState().patchRoute({ tz: "America/New_York", from: `2025-11-02T${hour}:30Z` });
    bar();
    fireEvent.click(screen.getByTestId("filter-popover-button"));
    const start = screen.getByRole("textbox", { name: "시작 시각" }) as HTMLInputElement;
    expect(start.value).toBe("2025-11-02 01:30");
    fireEvent.change(start, { target: { value: "2025-11-02 01:31" } });
    expect(useAppStore.getState().route.from).toBe(`2025-11-02T${hour}:31Z`);
    fireEvent.change(start, { target: { value: "2025-11-02 02:00" } });
    expect(useAppStore.getState().route.from).toBe("2025-11-02T07:00Z");
  });

  it("edits a fraction in the second occurrence of a repeated minute without moving the hour", () => {
    useAppStore.getState().patchRoute({ tz: "America/New_York", from: "2025-11-02T06:30:04.0000001Z" });
    bar();
    fireEvent.click(screen.getByTestId("filter-popover-button"));
    const start = screen.getByRole("textbox", { name: "시작 시각" }) as HTMLInputElement;
    expect(start.value).toBe("2025-11-02 01:30:04.0000001");
    fireEvent.change(start, { target: { value: "2025-11-02 01:30:04.0000002" } });
    expect(useAppStore.getState().route.from).toBe("2025-11-02T06:30:04.0000002Z");
  });

  it("uses the same clock in the calendar and keyboard modes, including the incident quick pick", () => {
    useAppStore.getState().patchRoute({ tz: "Asia/Seoul" });
    bar();
    fireEvent.click(screen.getByTestId("filter-popover-button"));
    fireEvent.click(screen.getByRole("button", { name: "종료 시각 달력" }));
    fireEvent.change(screen.getByLabelText("종료 시각"), { target: { value: "2025-05-30T02:15" } });
    expect(useAppStore.getState().route.to).toBe("2025-05-29T17:15Z");
    fireEvent.click(screen.getByRole("button", { name: "종료 시각 직접 입력" }));
    expect((screen.getByRole("textbox", { name: "종료 시각" }) as HTMLInputElement).value).toBe(
      "2025-05-30 02:15",
    );
    const incident = screen.getByRole("textbox", { name: "사건 시각" });
    fireEvent.change(incident, { target: { value: "2025-05-30 02:15" } });
    fireEvent.change(incident, { target: { value: "2025-05-3" } });
    expect(
      (screen.getByRole("button", { name: "사건 시각을 먼저 입력하세요" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    fireEvent.change(incident, { target: { value: "2025-05-30 02:15" } });
    fireEvent.click(screen.getByRole("button", { name: "사건 시각 ±6시간 적용" }));
    expect(useAppStore.getState().route).toMatchObject({
      from: "2025-05-29T11:15Z",
      to: "2025-05-29T23:15Z",
    });
  });

  it("popover keyboard: opening focuses the heading (not the first quick range), Tab cycles inside, Esc closes and returns focus", async () => {
    onTimeline();
    bar();
    const trigger = screen.getByRole("button", { name: /^조건/ });
    trigger.focus();
    fireEvent.click(trigger);
    const popover = screen.getByRole("dialog", { name: "조건" });
    // Review #10: focus lands on the popover heading so the first preset is not pre-armed.
    expect(document.activeElement).toBe(within(popover).getByRole("heading", { name: "조건" }));
    const first = await within(popover).findByRole("button", { name: /^사건 전체/ });
    const close = within(popover).getByRole("button", { name: /^닫기/ });
    close.focus();
    fireEvent.keyDown(close, { key: "Tab" });
    expect(document.activeElement).toBe(first);
    fireEvent.keyDown(first, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(close);
    fireEvent.keyDown(close, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "조건" })).toBeNull();
    expect(document.activeElement).toBe(trigger);
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
  });

  it("a pointer press outside closes the popover without moving focus", () => {
    bar();
    fireEvent.click(screen.getByRole("button", { name: /^조건/ }));
    expect(screen.getByRole("dialog", { name: "조건" })).toBeTruthy();
    fireEvent.pointerDown(document.body);
    expect(screen.queryByRole("dialog", { name: "조건" })).toBeNull();
  });

  it("검토 toolbar: 판정 + tag + search, no time range or 필터 popover", () => {
    const onReviewStatus = vi.fn();
    bar({ variant: "review", reviewStatus: "relevant", onReviewStatus });
    // The 조건 panel of 검토 holds only 표시 settings: no time range (S2).
    fireEvent.click(screen.getByRole("button", { name: /^조건/ }));
    expect(screen.queryByLabelText("시작 시각")).toBeNull();
    fireEvent.keyDown(screen.getByRole("dialog", { name: "조건" }), { key: "Escape" });
    const status = screen.getByRole("combobox", { name: "판정" }) as HTMLSelectElement;
    expect(status.value).toBe("relevant");
    fireEvent.change(status, { target: { value: "excluded" } });
    expect(onReviewStatus).toHaveBeenCalledWith("excluded");
    fireEvent.change(status, { target: { value: "" } });
    expect(onReviewStatus).toHaveBeenLastCalledWith(undefined);
    const tag = screen.getByLabelText("태그");
    fireEvent.change(tag, { target: { value: "악성" } });
    fireEvent.keyDown(tag, { key: "Enter" });
    expect(useFilterStore.getState().filters.tags).toEqual(["악성"]);
    expect(screen.getByRole("button", { name: "태그 악성 조건 제거" })).toBeTruthy();
  });

  it("보고 toolbar: export kind + search; the kind is the type filter, shown as 종류", () => {
    bar({ variant: "report", kindOptions: ["보고서", "아티팩트"] });
    expect(screen.queryByRole("combobox", { name: "판정" })).toBeNull();
    const kind = screen.getByRole("combobox", { name: "종류" }) as HTMLSelectElement;
    expect(Array.from(kind.options).map((o) => o.textContent)).toEqual(["전체", "보고서", "아티팩트"]);
    fireEvent.change(kind, { target: { value: "아티팩트" } });
    expect(useFilterStore.getState().filters.types).toEqual(["아티팩트"]);
    expect(useAppStore.getState().route.types).toEqual(["아티팩트"]);
    expect(screen.getByRole("button", { name: "종류 아티팩트 조건 제거" })).toBeTruthy();
    fireEvent.change(kind, { target: { value: "" } });
    expect(useFilterStore.getState().filters.types).toEqual([]);
  });

  it("outputs carry their kind so the 종류 filter applies to the loaded rows", () => {
    const rows = [
      "artifacts_browser",
      "report",
      "files",
      "docs_extract_manifest",
      "case_db",
      "fingerprint",
    ].map((name, index) =>
      COLLECTIONS.outputs.mapRow({ name, path: `C:/o/${name}.json` }, index, { ref: { id: "outputs" } }),
    );
    expect(rows.map((r) => r.artifactType)).toEqual([
      "아티팩트",
      "보고서",
      "목록·색인",
      "추출",
      "케이스 DB",
      "처리 기록",
    ]);
    const kept = applyClientFilters(rows, { ...EMPTY_FILTERS, types: ["보고서"] }).map((r) => r.title);
    expect(kept).toEqual(["report"]);
  });
});

describe("AXIOM preset columns", () => {
  afterEach(() => setAxiomMode(false));

  it("adds the tag/status column right after the title (kept in place) and renders two lines", () => {
    // The title keeps its place in the collection order (visual-polish S4: 시각 leads the timeline);
    // the AXIOM preset moves chip + title to the front in the grid (DataGrid orderedColumns).
    const cols = COLLECTIONS.timeline.columns;
    const at = cols.findIndex((c) => c.id === "title");
    expect(cols[at + 1]?.id).toBe("tagstatus");
    expect(new Set(presetColumnIds(cols, "axiom"))).toEqual(
      new Set(["title", "tagstatus", "timestamp", "path"]),
    );
    const r = row({ title: "로그온", artifactType: "evtx", reviewStatus: "relevant", tags: ["증거"] });
    const spec = cols[at];
    expect(spec && displayText(spec, r)).toBe("로그온");
    setAxiomMode(true);
    expect(spec && displayText(spec, r)).toBe("로그온\nevtx");
    expect(cols[at + 1] && displayText(cols[at + 1] as (typeof cols)[number], r)).toBe("● 관련 있음 · #증거");
  });
});
