// biome-ignore-all lint/a11y: the strip is an ARIA widget driven through its buttons
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { runCommand, subscribeCommands } from "../../commands/registry";
import { parseHash } from "../../router";
import { resetAppStore } from "../../state/store";
import { useFilterStore } from "../filters/filterStore";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import type { TimelineHistogramPayload } from "./histogram";
import { TimelineStrip } from "./TimelineStrip";

function payload(buckets: Array<[string, number]>, bucketSeconds: number): TimelineHistogramPayload {
  return {
    total_events: buckets.reduce((sum, [, count]) => sum + count, 0),
    parsed_events: buckets.reduce((sum, [, count]) => sum + count, 0),
    unparsed_events: 0,
    bucket_seconds: bucketSeconds,
    bucket_count: buckets.length,
    range_start: buckets[0]?.[0] ?? null,
    range_end: null,
    sources: [],
    buckets: buckets.map(([start, count], index) => ({
      index,
      start,
      end: new Date(Date.parse(start) + bucketSeconds * 1000).toISOString(),
      count,
    })),
  };
}

const THREE_HOURS = payload(
  [
    ["2026-10-01T10:00:00Z", 3],
    ["2026-10-01T11:00:00Z", 5],
    ["2026-10-01T12:00:00Z", 2],
  ],
  3600,
);

function renderStrip() {
  const { wrapper } = queryWrapper();
  return render(<TimelineStrip runId="r1" />, { wrapper });
}

async function bars(): Promise<HTMLElement[]> {
  const group = await screen.findByRole("group", { name: /시간 막대/ });
  return Array.from(group.querySelectorAll<HTMLElement>("button"));
}

beforeEach(() => {
  resetAppStore();
  useFilterStore.getState().patchFilters({ from: undefined, to: undefined });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("TimelineStrip", () => {
  it.each([
    ["2026-10-01T12:59Z", "2026-10-01T12:59:59.999999Z"],
    ["2026-10-01T12:59:59Z", "2026-10-01T12:59:59.999999Z"],
    ["2026-10-01T12:59:59.250Z", "2026-10-01T12:59:59.250999Z"],
    ["2026-10-01T12:59:59.2500000Z", "2026-10-01T12:59:59.2500000Z"],
  ])("requests the grid's exact end for a route ending at %s", async (to, expected) => {
    const calls = installFetch({ "/timeline-histogram": () => jsonResponse(THREE_HOURS) });
    useFilterStore.getState().patchFilters({ from: "2026-10-01T10:00:00.000Z", to });
    renderStrip();
    const windows = () =>
      calls.map(({ url }) => new URL(url, "http://localhost").searchParams.get("to")).filter(Boolean);
    await waitFor(() => expect(windows()).toHaveLength(1));
    expect(windows()).toEqual([expected]);
  });

  it("closes a keyboard range with two activations instead of selecting one bar twice", async () => {
    installFetch({ "/timeline-histogram": () => jsonResponse(THREE_HOURS) });
    renderStrip();
    const cols = await bars();
    expect(cols).toHaveLength(3);

    // First activation anchors; nothing is applied yet.
    fireEvent.click(cols[0] as HTMLElement);
    expect(useFilterStore.getState().filters.from).toBeUndefined();
    expect(cols[0]?.getAttribute("data-anchor")).toBe("");

    // The second activation closes the range over both ends.
    fireEvent.click(cols[2] as HTMLElement);
    await waitFor(() => expect(useFilterStore.getState().filters.from).toBe("2026-10-01T10:00:00.000Z"));
    expect(useFilterStore.getState().filters.to).toBe("2026-10-01T12:59:59.999Z");
    expect(cols[0]?.getAttribute("data-anchor")).toBeNull();
  });

  it.each([
    ["09", "이전 구간", "timeline.prev", "다음 구간", "10"],
    ["13", "다음 구간", "timeline.next", "이전 구간", "12"],
  ])(
    "blocks the wrong move from %s:00 by button or command",
    async (hour, wrong, command, correct, expectedHour) => {
      installFetch({ "/timeline-histogram": () => jsonResponse(THREE_HOURS) });
      resetAppStore({ route: parseHash("#/case/r1/explore/timeline") });
      const from = `2026-10-01T${hour}:00:00.000Z`;
      useFilterStore.getState().patchFilters({ from, to: `2026-10-01T${hour}:59:59.999Z` });
      renderStrip();

      const button = await screen.findByRole("button", { name: wrong });
      expect(button.getAttribute("aria-disabled")).toBe("true");
      expect(document.getElementById(button.getAttribute("aria-describedby") ?? "")?.textContent).toContain(
        "더 볼 구간이 없습니다",
      );
      fireEvent.click(button);
      await act(async () => {
        expect((await runCommand(command)).ok).toBe(false);
      });
      expect(useFilterStore.getState().filters.from).toBe(from);

      fireEvent.click(screen.getByRole("button", { name: correct }));
      await waitFor(() =>
        expect(useFilterStore.getState().filters.from).toBe(`2026-10-01T${expectedHour}:00:00.000Z`),
      );
    },
  );

  it("publishes the range commands when a range appears, not at every bar of a drag", async () => {
    installFetch({ "/timeline-histogram": () => jsonResponse(THREE_HOURS) });
    renderStrip();
    const cols = await bars();
    const published = vi.fn();
    onTestFinished(subscribeCommands(published));
    fireEvent.mouseDown(cols[0] as HTMLElement, { button: 0 });
    fireEvent.mouseEnter(cols[1] as HTMLElement);
    fireEvent.mouseEnter(cols[2] as HTMLElement);
    expect(cols[2]?.hasAttribute("data-selected")).toBe(true);
    expect(published).not.toHaveBeenCalled();
    fireEvent.mouseUp(cols[2] as HTMLElement);
    await waitFor(() => expect(published).toHaveBeenCalled());
  });

  it("keeps the anchored time, not its bar position, when the bars change before the second Enter", async () => {
    const LATER = payload(
      [
        ["2026-10-01T11:00:00Z", 5],
        ["2026-10-01T12:00:00Z", 2],
      ],
      3600,
    );
    installFetch({
      "/timeline-histogram": (url) => jsonResponse(url.searchParams.has("from") ? LATER : THREE_HOURS),
    });
    renderStrip();
    const cols = await bars();
    fireEvent.click(cols[0] as HTMLElement); // anchor 10:00~10:59

    // The range changes underneath the anchor: bar 0 is now 11:00, which was never anchored.
    useFilterStore
      .getState()
      .patchFilters({ from: "2026-10-01T11:00:00.000Z", to: "2026-10-01T12:59:59.999Z" });
    await waitFor(async () => expect(await bars()).toHaveLength(2));
    const later = await bars();
    expect(later[0]?.getAttribute("data-anchor")).toBeNull();
    fireEvent.click(later[1] as HTMLElement);

    await waitFor(() => expect(useFilterStore.getState().filters.from).toBe("2026-10-01T10:00:00.000Z"));
    expect(useFilterStore.getState().filters.to).toBe("2026-10-01T12:59:59.999Z");
  });

  it("applies the grid's type filter to strip counts and keeps it through a click", async ({
    onTestFinished,
  }) => {
    const previous = useFilterStore.getState().filters;
    onTestFinished(() => useFilterStore.getState().patchFilters(previous));
    useFilterStore.getState().patchFilters({ types: ["alpha"] });
    const calls = installFetch({
      "/timeline-histogram": () =>
        jsonResponse({ ...THREE_HOURS, supports_histogram_rows: true, time_undecided_rows: 9 }),
      "/timeline": () =>
        jsonResponse({
          events: [{ event_type: "alpha" }, { event_type: "beta" }, { event_type: "alpha" }],
          pagination: { total: 3, time_undecided_rows: 2 },
          histogram_rows: [
            { time: Date.parse("2026-10-01T10:13:22Z") / 1000, partial: false },
            { time: Date.parse("2026-10-01T11:32:08Z") / 1000, partial: false },
            { time: "unconfirmed", partial: true },
          ],
        }),
    });
    renderStrip();
    expect(
      await screen.findByText(
        /현재 필터 기준 · 이벤트 2건 중 막대 1건 · 시간대 미확정 현지 시각 1건 제외 · .*정할 수 없는 2건 제외/,
      ),
    ).toBeTruthy();
    const [bar] = await bars();
    expect(bar?.getAttribute("aria-label")).toMatch(/1건/);
    fireEvent.mouseUp(bar as HTMLElement);
    expect(useFilterStore.getState().filters).toMatchObject({
      types: ["alpha"],
      from: "2026-10-01T10:00:00.000Z",
      to: "2026-10-01T10:59:59.999Z",
    });
    expect(calls.some((call) => call.url.includes("histogram_rows=1"))).toBe(true);
  });

  it("discloses an unconfirmed-only timeline and the partially collected source", async () => {
    installFetch({
      "/timeline-histogram": () =>
        jsonResponse({
          ...payload([], 3600),
          total_events: 2,
          matched_events: 2,
          unconfirmed_events: 2,
          time_undecided_rows: 3,
          inputs_partial: true,
          partial_input_kinds: ["eventlog"],
        }),
    });
    renderStrip();
    const counts = await screen.findByText(/전체 처리 작업 기준 · 이벤트 2건 중 막대 0건/);
    expect(counts.textContent).toContain("시간대 미확정 현지 시각 2건 제외");
    expect(counts.textContent).toContain("기간 안인지 정할 수 없는 3건 제외");
    expect(counts.textContent).toContain("부분 수집 출처: eventlog");
    expect(await bars()).toHaveLength(0);
  });

  it("drills into an early event admitted by an open-ended range when the overview is empty", async () => {
    const from = "1970-01-02T00:00:00.000Z";
    useFilterStore.getState().patchFilters({ from });
    installFetch({
      "/timeline-histogram": (url) =>
        jsonResponse(url.searchParams.has("from") ? payload([[from, 1]], 300) : payload([], 300)),
    });
    renderStrip();
    const cols = await bars();
    expect(cols).toHaveLength(1);
    fireEvent.mouseUp(cols[0] as HTMLElement);
    expect(useFilterStore.getState().filters.from).toBe(from);
    expect(useFilterStore.getState().filters.to).toBe("1970-01-02T00:04:59.999Z");
  });

  it("says the histogram failed instead of rendering nothing", async () => {
    installFetch({ "/timeline-histogram": () => jsonResponse({ detail: "boom" }, 500) });
    renderStrip();
    expect(await screen.findByText(/시간 개요를 불러오지 못했습니다/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "다시 불러오기" })).toBeTruthy();
  });
});
