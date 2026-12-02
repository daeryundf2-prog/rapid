// biome-ignore-all lint/a11y: tests drive the 계열 개요 through its DOM roles
/**
 * craft-study S1: 계열 개요 — one small multiple per artifact family on the case's common date
 * axis (GET …/timeline-histogram?group=kind), named by the run tree, with verdict counts, the
 * busiest bucket's three-row preview and the families with no result folded into one line.
 */
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ReviewMapMark } from "../../api/caseDb";
import type { RunTree } from "../../api/runs";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import type { TreeModelNode } from "../tree/model";
import { filterEmptyNodes } from "../tree/model";
import type { TimelineHistogramPayload } from "../views/histogram";
import { FamilyOverview } from "./FamilyOverview";
import { emptyFamilies, familyOverview, fitBars, OTHER_FAMILY } from "./familyModel";
import { type ActivityBar, inclusiveTo } from "./overviewModel";

const HOUR = 3_600_000;
const T0 = Date.parse("2026-10-17T23:00:00Z"); // 10-18 08:00 KST

/** Hourly buckets; `counts[h]` = by_source of hour h after T0. */
function histogram(counts: Record<number, Record<string, number>>, hours = 72): TimelineHistogramPayload {
  const buckets: TimelineHistogramPayload["buckets"] = [];
  for (let h = 0; h < hours; h += 1) {
    const bySource = counts[h] ?? {};
    const count = Object.values(bySource).reduce((sum, value) => sum + value, 0);
    buckets.push({
      index: h,
      start: new Date(T0 + h * HOUR).toISOString(),
      end: new Date(T0 + (h + 1) * HOUR).toISOString(),
      count,
      by_source: bySource,
    });
  }
  const total = buckets.reduce((sum, bucket) => sum + bucket.count, 0);
  return {
    total_events: total,
    parsed_events: total,
    unparsed_events: 0,
    zone_undetermined_events: 0,
    bucket_seconds: 3600,
    bucket_count: buckets.length,
    range_start: buckets[0]?.start ?? null,
    range_end: buckets.at(-1)?.end ?? null,
    sources: [],
    buckets,
  };
}

// Day 1 (10-18 KST): browser 3, files 1. Day 2 (10-19): browser 5 at one hour, synthetic 2.
// Day 3 (10-20): docs 1, families past the server's named rows 4.
const PAYLOAD = histogram({
  0: { browser: 2, files: 1 },
  3: { browser: 1 },
  20: { browser: 5, synthetic: 2 },
  44: { docs: 1, [OTHER_FAMILY]: 4 },
});

const TREE: RunTree = {
  run_id: "r1",
  root: {},
  nodes: [
    {
      id: "artifacts",
      label: "아티팩트",
      count: 7,
      children: [
        {
          id: "artifacts-group:web",
          label: "웹·브라우저",
          count: 6,
          children: [
            {
              id: "artifacts:browser",
              label: "브라우저",
              count: 6,
              collection: "artifacts",
              kind: "browser",
            },
            { id: "artifacts:p2p", label: "P2P·토렌트", count: 0, collection: "artifacts", kind: "p2p" },
          ],
        },
        {
          id: "artifacts-group:eventlog",
          label: "이벤트 로그",
          count: 1,
          children: [
            { id: "artifacts:eventlog", label: "EVTX", count: 1, collection: "artifacts", kind: "eventlog" },
          ],
        },
      ],
    },
  ],
};

function mark(over: Partial<ReviewMapMark>): ReviewMapMark {
  return {
    citation_id: "M",
    target_type: "artifact",
    target_id: "1",
    status: "relevant",
    tags: [],
    note: "",
    include_in_report: false,
    updated_at: "2026-11-27T00:00:00Z",
    collection: "artifacts",
    kind: "browser",
    locator: "/artifacts/0",
    ...over,
  };
}

const MARKS = [
  mark({}),
  mark({ status: "excluded" }),
  mark({ status: "unreviewed", tags: ["북마크"] }),
  mark({ collection: "files", kind: "", status: "needs-review" }),
  // A timeline mark has no family: not counted.
  mark({ collection: "timeline", kind: "", status: "relevant" }),
];

describe("familyOverview", () => {
  it("one row per family over the common day axis, most events first, 기타 계열 last", () => {
    const overview = familyOverview(PAYLOAD, "Asia/Seoul", TREE, MARKS);
    expect(overview.unit).toBe("day");
    expect(overview.axis.map((bar) => bar.label)).toEqual(["10-18 (일)", "10-19 (월)", "10-20 (화)"]);
    expect(overview.rows.map((row) => [row.key, row.label, row.count, row.bars])).toEqual([
      ["browser", "브라우저", 8, [3, 5, 0]],
      ["synthetic", "synthetic", 2, [0, 2, 0]],
      ["docs", "문서", 1, [0, 0, 1]],
      ["files", "파일", 1, [1, 0, 0]],
      [OTHER_FAMILY, "기타 계열", 4, [0, 0, 4]],
    ]);
    const browser = overview.rows[0];
    expect(browser?.peak).toBe(1);
    // The busiest server bucket of the family (10-19 04:00 KST hour, 5 events).
    expect(browser?.busiest).toEqual({ startMs: T0 + 20 * HOUR, endMs: T0 + 21 * HOUR, count: 5 });
    expect(browser?.verdicts).toEqual({ relevant: 1, "needs-review": 0, excluded: 1, bookmark: 1 });
    expect(overview.rows.find((row) => row.key === "files")?.verdicts["needs-review"]).toBe(1);
  });

  it("'이 계열만' targets: a tree kind, files / docs; none for a family the tree does not list", () => {
    const { rows } = familyOverview(PAYLOAD, "Asia/Seoul", TREE, MARKS);
    const open = Object.fromEntries(rows.map((row) => [row.key, row.open]));
    expect(open).toEqual({
      browser: { collection: "artifacts", kind: "browser" },
      synthetic: null,
      docs: { collection: "docs" },
      files: { collection: "files" },
      [OTHER_FAMILY]: null,
    });
  });

  it("families with records but no timed event, from the run tree", () => {
    const { untimed } = familyOverview(PAYLOAD, "Asia/Seoul", TREE, MARKS);
    expect(untimed).toEqual(["EVTX"]);
  });

  it("결과 없는 계열 is the tree's own empty set: a hidden domain once, not its children", () => {
    const node = (id: string, extra: Partial<TreeModelNode> = {}): TreeModelNode => ({
      id,
      label: id,
      route: { collection: "artifacts" },
      ...extra,
    });
    const hidden = (id: string, children?: TreeModelNode[]) =>
      node(id, { hiddenReason: "결과 없음", ...(children ? { children } : {}) });
    const nodes: TreeModelNode[] = [
      node("a", { children: [node("a1"), hidden("a2")] }),
      hidden("b", [hidden("b1"), hidden("b2")]),
      hidden("c"),
    ];
    expect(emptyFamilies(nodes)).toEqual(["a2", "b", "c"]);
    expect(emptyFamilies(nodes)).toHaveLength(filterEmptyNodes(nodes, false).hiddenCount);
  });

  it("bars past the column's room merge into spans; each row's peak is taken again", () => {
    const overview = familyOverview(PAYLOAD, "Asia/Seoul", TREE, MARKS);
    expect(fitBars(overview, 3, "Asia/Seoul")).toMatchObject({ merged: false, axis: overview.axis });
    const fitted = fitBars(overview, 2, "Asia/Seoul");
    expect(fitted.merged).toBe(true);
    expect(fitted.axis.map((bar) => [bar.label, bar.count])).toEqual([
      ["10-18 (일)–10-19 (월)", 11],
      ["10-20 (화)", 5],
    ]);
    expect(fitted.axis[0]?.startMs).toBe(overview.axis[0]?.startMs);
    expect(fitted.axis[1]?.endMs).toBe(overview.axis[2]?.endMs);
    expect(fitted.rows.map((row) => [row.key, row.bars, row.peak])).toEqual([
      ["browser", [8, 0], 0],
      ["synthetic", [2, 0], 0],
      ["docs", [0, 1], 1],
      ["files", [1, 0], 0],
      [OTHER_FAMILY, [0, 4], 1],
    ]);
    // 240 server buckets in a 390 px pane's ~110 bars: none beyond the room.
    const many = {
      ...overview,
      axis: Array.from({ length: 240 }, () => overview.axis[0] as ActivityBar),
      rows: [],
    };
    expect(fitBars(many, 110, "UTC").axis.length).toBeLessThanOrEqual(110);
  });

  it("기타 계열: the server's folded families feed its verdicts and leave the untimed list", () => {
    const payload = { ...PAYLOAD, other_sources: ["eventlog"] };
    const marks = [...MARKS, mark({ kind: "eventlog", status: "relevant" })];
    const overview = familyOverview(payload, "Asia/Seoul", TREE, marks);
    expect(overview.untimed).toEqual([]);
    expect(overview.rows.find((row) => row.key === OTHER_FAMILY)?.verdicts.relevant).toBe(1);
  });

  it("inclusiveTo: a whole-second end becomes that last second, read whole by the server", () => {
    expect(inclusiveTo(Date.parse("2026-10-18T15:00:00Z"))).toBe("2026-10-18T14:59:59Z");
    expect(inclusiveTo(Date.parse("2026-10-18T15:00:00.500Z"))).toBe("2026-10-18T15:00:00.499999Z");
  });
});

describe("FamilyOverview (접수)", () => {
  beforeEach(() => {
    const hash = "#/case/r1/intake?tz=Asia%2FSeoul";
    window.location.hash = hash;
    useAppStore.setState({ route: parseHash(hash) });
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    window.location.hash = "";
  });

  const events = [
    {
      timestamp: "2026-10-18T19:05:00Z",
      source: "artifacts",
      summary: "Artifact event: browser-history a",
      details: { kind: "browser" },
    },
    {
      timestamp: "2026-10-18T19:06:00Z",
      source: "artifacts",
      summary: "synthetic",
      details: { kind: "synthetic" },
    },
    {
      timestamp: "2026-10-18T19:07:00Z",
      source: "artifacts",
      summary: "Artifact event: browser-history b",
      details: { kind: "browser" },
    },
    {
      timestamp: "2026-10-18T19:08:00Z",
      source: "artifacts",
      summary: "Artifact event: browser-history c",
      details: { kind: "browser" },
    },
    {
      timestamp: "2026-10-18T19:09:00Z",
      source: "artifacts",
      summary: "Artifact event: browser-history d",
      details: { kind: "browser" },
    },
  ];

  it("lists the families, opens the largest one's preview, and routes 이 계열만 / 타임라인에서 보기", async () => {
    const calls = installFetch({
      "/timeline-histogram": () => jsonResponse(PAYLOAD),
      // The server's family= condition and limit (record order).
      "/timeline": (url) =>
        jsonResponse({
          events: events
            .filter((event) => url.searchParams.getAll("family").includes(event.details.kind))
            .slice(0, Number(url.searchParams.get("limit"))),
        }),
    });
    renderWithClient(
      <FamilyOverview
        runId="r1"
        completed
        events={16}
        tree={TREE}
        review={{ marks: MARKS, truncated: false }}
        reviewFailed={false}
        empty={["P2P·토렌트"]}
      />,
    );
    const section = await screen.findByTestId("dash-families");
    await waitFor(() => expect(within(section).getAllByTestId("dash-family")).toHaveLength(5));
    expect(calls[0]?.url).toBe("/api/runs/r1/timeline-histogram?group=kind&instants=1");
    // Each row is scaled to its own busiest span, and the heading says so (review #125 P3-1).
    expect(
      within(section).getByRole("heading", { name: /막대 높이는 계열마다 그 계열의 가장 많은 \S+ 기준/ }),
    ).toBeTruthy();
    const [browser] = within(section).getAllByTestId("dash-family");
    expect(browser?.textContent).toContain("브라우저");
    expect(browser?.textContent).toContain("8건");
    // The largest family's preview is open: its first three events of its busiest hour (family=).
    const preview = await within(browser as HTMLElement).findByRole("list");
    const lines = within(preview)
      .getAllByRole("listitem")
      .map((item) => item.textContent);
    expect(lines).toEqual([
      "2026-10-19 04:05:00browser-history a",
      "2026-10-19 04:07:00browser-history b",
      "2026-10-19 04:08:00browser-history c",
    ]);
    const previewCall = calls.find((call) => call.url.startsWith("/api/runs/r1/timeline?"));
    expect(previewCall?.url).toContain("from=2026-10-18T19%3A00%3A00.000Z");
    expect(previewCall?.url).toContain("to=2026-10-18T19%3A59%3A59Z");
    expect(previewCall?.url).toContain("family=browser");
    expect(previewCall?.url).toContain("limit=3");
    expect(calls.every((call) => call.method === "GET")).toBe(true);
    // The other families' previews load only when opened.
    expect(calls.filter((call) => call.url.startsWith("/api/runs/r1/timeline?"))).toHaveLength(1);
    expect(within(section).getByText("결과 없는 계열 1개 · 시각 이벤트 없는 계열 1개")).toBeTruthy();

    fireEvent.click(within(browser as HTMLElement).getByRole("button", { name: "브라우저만 보기" }));
    expect(useAppStore.getState().route).toMatchObject({ collection: "artifacts", kind: "browser" });
  });

  it("untimed families wait for the histogram; its answer seeds the timeline's default histogram", async () => {
    let answer: (value: Response) => void = () => {};
    installFetch({
      "/timeline-histogram": () => new Promise<Response>((resolve) => (answer = resolve)),
      "/timeline": () => jsonResponse({ events }),
    });
    const { client } = renderWithClient(
      <FamilyOverview
        runId="r1"
        completed
        events={16}
        tree={TREE}
        review={{ marks: MARKS, truncated: false }}
        reviewFailed={false}
        empty={["P2P·토렌트"]}
      />,
    );
    const section = await screen.findByTestId("dash-families");
    // While the histogram is on its way, browser (timed, 6 records) must not read as untimed.
    expect(within(section).getByText("결과 없는 계열 1개")).toBeTruthy();
    answer(jsonResponse(PAYLOAD));
    await waitFor(() => expect(within(section).getAllByTestId("dash-family")).toHaveLength(5));
    expect(within(section).getByText("결과 없는 계열 1개 · 시각 이벤트 없는 계열 1개")).toBeTruthy();
    expect(client.getQueryData(["timeline-histogram", "r1"])).toMatchObject({ buckets: PAYLOAD.buckets });
  });

  it("counts only pivotable events and discloses unknown time zones without changing the default histogram", async () => {
    const timed = histogram({ 0: { browser: 2 } });
    installFetch({
      "/timeline-histogram": (url) =>
        jsonResponse(
          url.searchParams.get("instants") === "1"
            ? { ...timed, total_events: 3, zone_undetermined_events: 1 }
            : histogram({ 0: { browser: 3 } }),
        ),
      "/timeline": () => jsonResponse({ events: events.slice(0, 2) }),
    });
    const { client } = renderWithClient(
      <FamilyOverview
        runId="r1"
        completed
        events={3}
        tree={TREE}
        review={{ marks: [], truncated: false }}
        reviewFailed={false}
      />,
    );
    const family = await screen.findByTestId("dash-family");
    expect(family.textContent).toContain("2건");
    expect(screen.getByText(/시간대가 정해지지 않은 현지 시각 1건/)).toBeTruthy();
    expect(client.getQueryData(["timeline-histogram", "r1"])).toBeUndefined();
  });

  it("타임라인에서 보기 opens that family's events of its busiest day in the display zone", async () => {
    installFetch({
      "/timeline-histogram": () => jsonResponse({ ...PAYLOAD, other_sources: ["prefetch", "lnk"] }),
      "/timeline": () => jsonResponse({ events }),
    });
    renderWithClient(
      <FamilyOverview
        runId="r1"
        completed
        events={16}
        tree={TREE}
        review={{ marks: MARKS, truncated: false }}
        reviewFailed={false}
      />,
    );
    const section = await screen.findByTestId("dash-families");
    await waitFor(() => expect(within(section).getAllByTestId("dash-family")).toHaveLength(5));
    const rows = within(section).getAllByTestId("dash-family");
    fireEvent.click(within(rows[3] as HTMLElement).getByRole("button", { name: /^파일 가장 많은 날 10-18/ }));
    // 10-18 00:00 KST = 10-17 15:00Z, including fractions of the last second (family=files).
    expect(useAppStore.getState().route).toMatchObject({
      collection: "timeline",
      from: "2026-10-17T15:00:00.000Z",
      to: "2026-10-18T14:59:59Z",
      family: ["files"],
    });
    // 기타 계열: the families the server folded into it.
    fireEvent.click(
      within(rows[4] as HTMLElement).getByRole("button", { name: /^기타 계열 가장 많은 날 10-20/ }),
    );
    expect(useAppStore.getState().route).toMatchObject({
      collection: "timeline",
      family: ["prefetch", "lnk"],
    });
  });

  it("verdict counts from a truncated review map are lower bounds; a run without timed events still lists its families", async () => {
    installFetch({
      "/timeline-histogram": () => jsonResponse(PAYLOAD),
      "/timeline": () => jsonResponse({ events }),
    });
    renderWithClient(
      <FamilyOverview
        runId="r1"
        completed
        events={16}
        tree={TREE}
        review={{ marks: MARKS, truncated: true }}
        reviewFailed={false}
      />,
    );
    const section = await screen.findByTestId("dash-families");
    await waitFor(() => expect(within(section).getAllByTestId("dash-family")).toHaveLength(5));
    const [browser] = within(section).getAllByTestId("dash-family");
    expect(browser?.textContent).toContain("1+");
    cleanup();
    renderWithClient(
      <FamilyOverview
        runId="r1"
        completed
        events={0}
        tree={TREE}
        review={{ marks: [], truncated: false }}
        reviewFailed={false}
        empty={["P2P·토렌트"]}
      />,
    );
    const empty = await screen.findByTestId("dash-families");
    expect(empty.textContent).toContain("시각이 있는 이벤트가 없습니다.");
    // No timed event at all: every family with records is "시각 이벤트 없음" (browser, EVTX).
    expect(within(empty).getByText("결과 없는 계열 1개 · 시각 이벤트 없는 계열 2개")).toBeTruthy();
  });
});
