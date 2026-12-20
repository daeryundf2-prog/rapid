import { describe, expect, it } from "vitest";
import type { ReviewMapMark } from "../../api/caseDb";
import type { CaseEvidence, RunProblems } from "../../api/cases";
import type { CanonicalCounts, RunTree } from "../../api/runs";
import { sealState } from "../case/integrity";
import { buildTreeModel } from "../tree/model";
import type { TimelineHistogramPayload } from "../views/histogram";
import {
  activityBars,
  activityList,
  evidenceBriefing,
  isEmptyRun,
  processingErrors,
  questionCards,
  relevantNotInReport,
  todoItems,
  todoNoneSentence,
  todoRehashTargets,
  unreviewedIndicators,
  verdictCount,
} from "./overviewModel";

function mark(overrides: Partial<ReviewMapMark>): ReviewMapMark {
  return {
    citation_id: "M",
    target_type: "run_output",
    target_id: "1",
    status: "relevant",
    tags: [],
    note: "",
    include_in_report: false,
    updated_at: "2026-11-27T00:00:00Z",
    collection: "timeline",
    kind: "",
    locator: "/events/1",
    ...overrides,
  };
}

function problems(byLevel: Record<string, number>): RunProblems {
  return {
    run_id: "r1",
    total: Object.values(byLevel).reduce((a, b) => a + b, 0),
    by_level: byLevel,
    limit: 20,
    groups: [],
  };
}

const evidence = (status: string, extra: Partial<CaseEvidence> = {}): CaseEvidence => ({
  citation_id: `C-${status}`,
  case_id: "case-1",
  evidence_number: "E-01",
  display_name: "disk",
  source_type: "raw",
  path: "/ev/disk.dd",
  size_bytes: 10,
  hash_verify: true,
  hash_expected: "",
  hash_status: status,
  hash_status_label: status,
  hash_message: "",
  hashes: {},
  added_at: null,
  runs: [],
  ...extra,
});

const counts = (overrides: Partial<CanonicalCounts> = {}): CanonicalCounts => ({
  validation_issues: 0,
  outputs: 0,
  artifacts: 16,
  docs: 5,
  files: 9,
  timeline_events: 720,
  review_items: 0,
  indicators: 39,
  ...overrides,
});

describe("먼저 할 일 (F7)", () => {
  it("lists only what applies, in order: hash, problems, indicators, report gap", () => {
    const items = todoItems({
      seal: sealState([evidence("not-requested")]),
      problems: problems({ error: 5, warning: 26, notice: 11 }),
      indicators: 39,
      marks: [
        mark({ citation_id: "1", status: "relevant" }),
        mark({ citation_id: "2", status: "relevant", include_in_report: true }),
        mark({ citation_id: "3", collection: "indicators", status: "excluded" }),
      ],
    });
    expect(items.map((item) => item.id)).toEqual(["hash", "problems", "indicators", "report-gap"]);
    expect(items[0]?.text).toBe("증거 1건의 해시를 검증하지 않았습니다");
    expect(items[0]?.action).toBe("검증");
    expect(items[1]?.text).toBe("처리 오류 5건이 있습니다");
    expect(items[1]?.action).toBe("처리 화면에서 보기");
    expect(items[2]?.text).toBe("판정하지 않은 지표 후보 38건");
    expect(items[3]?.text).toBe("관련 있음 1건이 보고서에 포함되지 않았습니다");
  });

  it("drops briefing lines routed to 처리 (the one 처리 오류 to-do says it) and keeps evidence lines", () => {
    const lines = evidenceBriefing([
      { severity: "경고", text: "처리 오류 3건", route: { collection: "process" } },
      {
        severity: "주의",
        text: "인코딩·난독화 PowerShell 230건",
        route: { collection: "artifacts", flags: ["x"] },
      },
      { severity: "주의", text: "처리 경고 41건", route: { collection: "process" } },
      { severity: "정상", text: "눈에 띄는 항목 없음", route: null },
    ]);
    expect(lines.map((line) => line.text)).toEqual(["인코딩·난독화 PowerShell 230건", "눈에 띄는 항목 없음"]);
  });

  it("says a broken seal as an error and names mismatch / failure counts", () => {
    const [item] = todoItems({
      seal: sealState([evidence("mismatched"), evidence("failed", { citation_id: "f" })]),
      problems: undefined,
      indicators: undefined,
      marks: undefined,
    });
    expect(item?.severity).toBe("danger");
    expect(item?.text).toBe("증거 무결성이 깨졌습니다: 기대값 불일치 1건, 계산 실패 1건");
    expect(item?.action).toBe("다시 검증");
    const mismatched = sealState([evidence("mismatched")]);
    const [mismatchOnly] = todoItems({
      seal: mismatched,
      problems: undefined,
      indicators: undefined,
      marks: undefined,
    });
    // review #101 P3-2: [다시 검증] on a mismatch line hashes the mismatched evidence itself.
    expect(mismatchOnly?.action).toBe("다시 검증");
    expect(todoRehashTargets(mismatched).map((e) => e.citation_id)).toEqual(["C-mismatched"]);
    // A matched item next to a failed one is not part of the broken line's action.
    const mixed = sealState([evidence("failed"), evidence("matched", { citation_id: "m" })]);
    expect(todoRehashTargets(mixed).map((e) => e.citation_id)).toEqual(["C-failed"]);
  });

  it("says folder evidence has no hash instead of offering a hash it cannot run (review #101 P1-1)", () => {
    const folder = evidence("not-requested", { citation_id: "d", size_bytes: null });
    const [item] = todoItems({
      seal: sealState([folder]),
      problems: undefined,
      indicators: undefined,
      marks: undefined,
    });
    expect(item?.id).toBe("hash");
    expect(item?.text).toContain("폴더 증거 1건은 해시가 없습니다");
    expect(item?.text).not.toContain("검증하지 않았습니다");
    expect(item?.action).toBe("해시 자세히");
  });

  it("says mark-based counts are bounds when the review-map was truncated (review #101 P3-4)", () => {
    const items = todoItems({
      seal: null,
      problems: undefined,
      indicators: 10,
      marks: [
        mark({ citation_id: "1", status: "relevant" }),
        mark({ collection: "indicators", status: "excluded" }),
      ],
      marksTruncated: true,
    });
    expect(items.map((i) => i.text)).toEqual([
      "판정하지 않은 지표 후보 최대 9건 (판정 목록이 잘려 정확히 세지 못함)",
      "관련 있음 1건 이상이 보고서에 포함되지 않았습니다 (판정 목록이 잘림)",
    ]);
  });

  it("never says hashes were all checked when they were not (review #101 P2-4)", () => {
    const done = "처리 문제, 지표 후보, 보고서 포함을 확인했습니다";
    expect(todoNoneSentence(sealState([evidence("hashing")]), true)).toContain("해시를 검증하는 중입니다");
    expect(todoNoneSentence(null, true)).toContain("케이스에 연결되지 않아 확인할 증거 해시가 없습니다");
    expect(todoNoneSentence(sealState([]), true)).toContain("해시할 증거가 없습니다");
    expect(todoNoneSentence(sealState([evidence("computed")]), true)).toContain("계산만");
    expect(todoNoneSentence(sealState([evidence("matched")]), true)).toContain(
      "마지막 검증 때 기대값과 일치",
    );
    expect(todoNoneSentence(sealState([evidence("matched")]), true)).toContain(done);
    for (const seal of [null, sealState([evidence("hashing")]), sealState([evidence("matched")])])
      expect(todoNoneSentence(seal, true)).not.toContain("모두 확인");
    // A cancelled / failed run counted no indicators or marks: it does not claim it did.
    const cancelled = todoNoneSentence(sealState([evidence("matched")]), false);
    expect(cancelled).not.toContain(done);
    expect(cancelled).toContain("지표 후보와 보고서 포함은 세지 않았습니다");
  });

  it("is empty when nothing applies (hashing, matched, computed, no seal, warnings and notices only, all reviewed)", () => {
    for (const status of ["hashing", "matched", "computed"]) {
      expect(
        todoItems({
          seal: sealState([evidence(status)]),
          problems: problems({ warning: 26, notice: 4 }),
          indicators: 1,
          marks: [mark({ collection: "indicators", status: "excluded" })],
        }),
      ).toEqual([]);
    }
    expect(todoItems({ seal: null, problems: undefined, indicators: undefined, marks: undefined })).toEqual(
      [],
    );
  });

  it("counts processing errors only (warnings and notices stay on the 처리 stage) and verdict marks only", () => {
    expect(processingErrors(problems({ error: 2, warning: 3, notice: 9 }))).toBe(2);
    expect(processingErrors(problems({ warning: 3, notice: 9, failed: 3 }))).toBe(0);
    expect(processingErrors(undefined)).toBe(0);
    // Groups win over by_level: the count matches the 처리 문제 card the action opens.
    const group = (level: string, count: number) => ({
      reason_id: level,
      label_ko: level,
      level,
      count,
      steps: [],
      items: [],
    });
    expect(
      processingErrors({
        ...problems({ notice: 33, error: 4 }),
        groups: [group("error", 3), group("error", 2), group("warning", 23), group("notice", 6)],
      }),
    ).toBe(5);
    expect(
      unreviewedIndicators(5, [
        mark({ collection: "indicators", status: "unreviewed" }),
        mark({ collection: "indicators", status: "relevant" }),
        mark({ collection: "timeline", status: "relevant" }),
      ]),
    ).toBe(4);
    expect(
      unreviewedIndicators(1, [mark({ collection: "indicators" }), mark({ collection: "indicators" })]),
    ).toBe(0);
    expect(unreviewedIndicators(undefined, [])).toBeUndefined();
    expect(relevantNotInReport(undefined)).toBeUndefined();
  });
});

describe("사건 숫자 (F6)", () => {
  const review = (byStatus: Record<string, number>) => ({
    run_id: "r1",
    database: "/db",
    case_id: "c",
    exists: true,
    by_status: byStatus,
    include_in_report: 0,
    case_json: { bookmarks: 0, include_in_report: 0 },
    report_candidates: 0,
    report_max_items: 5000,
  });

  it("counts verdict marks only; a case without verdicts counts 0 (no breakdown shown)", () => {
    expect(verdictCount(review({ relevant: 7, "needs-review": 3, excluded: 3, unreviewed: 2 }))).toBe(13);
    expect(verdictCount(review({ unreviewed: 4 }))).toBe(0);
    expect(verdictCount(undefined)).toBe(0);
  });

  it("detects a run that collected nothing", () => {
    expect(isEmptyRun(counts({ artifacts: 0, docs: 0, files: 0, timeline_events: 0, indicators: 0 }))).toBe(
      true,
    );
    expect(isEmptyRun(counts())).toBe(false);
    expect(isEmptyRun(undefined)).toBe(false);
  });
});

describe("질문 카드", () => {
  const kind = (name: string, count: number, types?: Record<string, number>) => ({
    id: `artifacts:${name}`,
    label: name,
    count,
    collection: "artifacts" as const,
    kind: name,
    ...(types ? { artifact_type_counts: types } : {}),
  });
  const tree = (withGps: boolean): RunTree => ({
    run_id: "r1",
    root: {},
    nodes: [
      kind("windows-execution", 7),
      kind("browser", 9, { "browser-download": 2, "browser-history": 7 }),
      kind("media-image", 3, { "media-image": 3 }),
    ],
    ...(withGps
      ? {
          flags: {
            total: 1,
            by_grade: { A: 0, B: 0, C: 1 },
            by_rule: [{ id: "media.gps_present", label: "GPS 좌표 포함", grade: "C", count: 1 }],
          },
        }
      : {}),
  });
  const cards = (withGps: boolean) =>
    questionCards(buildTreeModel({ summary: { summary: { counts: counts() } }, tree: tree(withGps) }));

  it("gives one card per question, in question order, counting the list the card opens", () => {
    const all = cards(true);
    expect(all.map((c) => [c.id, c.label])).toEqual([
      ["exec", "실행 흔적"],
      ["usb", "USB·장치"],
      ["logon", "로그인·계정"],
      ["hidden", "삭제·은닉 흔적"],
      ["photo", "GPS 사진"],
      ["docs", "문서"],
      ["download", "다운로드"],
    ]);
    const card = (id: string) => all.find((c) => c.id === id);
    expect(card("exec")).toMatchObject({ count: 7, population: "‘실행 흔적 전체’ 목록" });
    expect(card("exec")?.node.target).toMatchObject({ collection: "artifacts", kind: "windows-execution" });
    expect(card("photo")).toMatchObject({ count: 1, population: "‘GPS 좌표 포함’ 목록" });
    expect(card("download")).toMatchObject({ count: 2, population: "‘다운로드’ 목록" });
    expect(card("download")?.node.target).toMatchObject({ kind: "browser", types: ["browser-download"] });
    // WHY: An empty question is still a card: the absence of evidence is an answer, with its reason.
    expect(card("usb")).toMatchObject({ count: 0 });
    expect(card("usb")?.node.disabledReason).toBeTruthy();
  });

  it("counts every photo when the GPS rule was not counted", () => {
    expect(cards(false).find((c) => c.id === "photo")).toMatchObject({
      label: "사진",
      count: 3,
      population: "‘이미지’ 목록",
    });
  });
});

function payload(buckets: Array<[string, number]>, bucketSeconds = 3600): TimelineHistogramPayload {
  return {
    total_events: buckets.reduce((sum, [, c]) => sum + c, 0),
    parsed_events: 0,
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

describe("날짜별 활동 (F6)", () => {
  it("draws one bar per display-zone day, empty days kept, and finds the busiest day and hour", () => {
    const activity = activityBars(
      payload([
        ["2026-10-17T23:00:00Z", 2], // 10-18 08:00 KST
        ["2026-10-18T05:00:00Z", 4],
        ["2026-10-20T01:00:00Z", 10],
        ["2026-10-20T02:00:00Z", 3],
      ]),
      "Asia/Seoul",
    );
    expect(activity.unit).toBe("day");
    expect(activity.bars.map((bar) => [bar.label, bar.count])).toEqual([
      ["10-18 (일)", 6],
      ["10-19 (월)", 0],
      ["10-20 (화)", 13],
    ]);
    expect(activity.total).toBe(19);
    expect(activity.busiest?.label).toBe("10-20 (화)");
    expect(activity.busiest?.ratio).toBe(1);
    expect(activity.busiestHour).toEqual({
      startMs: Date.parse("2026-10-20T01:00:00Z"),
      endMs: Date.parse("2026-10-20T02:00:00Z"),
      count: 10,
    });
    // Day bounds are KST midnights.
    expect(new Date(activity.bars[0]?.startMs ?? 0).toISOString()).toBe("2026-10-17T15:00:00.000Z");
  });

  it("aligns the busiest hour to the display zone's hour at +05:30 (review #101 re-review P3)", () => {
    // 30-min UTC buckets: 18:30Z and 19:00Z are 00:00 and 00:30 on 10-20 in Asia/Kolkata (+05:30).
    const activity = activityBars(
      payload(
        [
          ["2026-10-19T18:30:00Z", 7],
          ["2026-10-19T19:00:00Z", 5],
          ["2026-10-20T05:00:00Z", 3],
        ],
        1800,
      ),
      "Asia/Kolkata",
    );
    expect(activity.busiest?.label).toBe("10-20 (화)");
    expect(activity.busiestHour).toEqual({
      startMs: Date.parse("2026-10-19T18:30:00Z"), // 00:00 local, not 23:30 of 10-19
      endMs: Date.parse("2026-10-19T19:30:00Z"),
      count: 12,
    });
    // Hourly UTC buckets straddle +05:30 hours: no hour is claimed rather than a wrong one.
    const hourly = activityBars(
      payload(
        [
          ["2026-10-20T04:00:00Z", 4],
          ["2026-10-20T05:00:00Z", 6],
        ],
        3600,
      ),
      "Asia/Kolkata",
    );
    expect(hourly.unit).toBe("day");
    expect(hourly.busiestHour).toBeNull();
    // UTC keeps its UTC hours.
    const utc = activityBars(payload([["2026-10-20T04:00:00Z", 4]], 3600), "utc");
    expect(utc.busiestHour?.startMs).toBe(Date.parse("2026-10-20T04:00:00Z"));
  });

  it("switches to month bars past 62 days and gives no hour inside a month", () => {
    const activity = activityBars(
      payload(
        [
          ["2026-01-05T00:00:00Z", 3],
          ["2026-04-10T00:00:00Z", 8],
        ],
        86_400,
      ),
      "utc",
    );
    expect(activity.unit).toBe("month");
    expect(activity.bars.map((bar) => [bar.label, bar.count])).toEqual([
      ["2026-01", 3],
      ["2026-02", 0],
      ["2026-03", 0],
      ["2026-04", 8],
    ]);
    expect(activity.busiestHour).toBeNull();
  });

  it("never puts a server bucket that crosses a display-zone midnight on one date (review #101 P2-2)", () => {
    // The review's repro: 6 h UTC buckets over 29 days; 10 events at KST 10-14 10:00 and 50 at
    // KST 10-15 01:00 (bucket 2026-10-14T12:00Z..18:00Z = KST 21:00..03:00).
    const activity = activityBars(
      payload(
        [
          ["2026-10-01T00:00:00Z", 5],
          ["2026-10-14T00:00:00Z", 10],
          ["2026-10-14T12:00:00Z", 50],
          ["2026-10-30T00:00:00Z", 5],
        ],
        21_600,
      ),
      "Asia/Seoul",
    );
    expect(activity.unit).toBe("range");
    expect(activity.busiest?.count).toBe(50);
    expect(activity.busiest?.label).toBe("10-14 21:00–10-15 03:00");
    // The bar opens exactly the bucket it counts, so the timeline shows the same number.
    expect(new Date(activity.busiest?.startMs ?? 0).toISOString()).toBe("2026-10-14T12:00:00.000Z");
    expect(new Date(activity.busiest?.endMs ?? 0).toISOString()).toBe("2026-10-14T18:00:00.000Z");
    expect(activity.bars.some((bar) => bar.count === 60)).toBe(false);
    expect(activity.total).toBe(70);
    // The same buckets in UTC fit the days: day bars stay.
    const utc = payload(
      [
        ["2026-10-14T00:00:00Z", 10],
        ["2026-10-14T12:00:00Z", 50],
      ],
      21_600,
    );
    expect(activityBars(utc, "utc").unit).toBe("day");
  });

  it("is empty without events", () => {
    expect(activityBars(undefined, "utc").busiest).toBeNull();
    expect(activityBars(payload([["2026-01-01T00:00:00Z", 0]]), "utc").bars).toEqual([]);
  });

  it("a bucket in a repeated midnight hour (Asia/Amman 2021-10-29) falls back to the server buckets", () => {
    // WHY: The 21:00Z timestamp belongs to the first Amman midnight, before the resolved day starts at 22:00Z.
    const activity = activityBars(payload([["2021-10-28T21:00:00Z", 1]]), "Asia/Amman");
    expect(activity.total).toBe(1);
    expect(activity.bars.reduce((sum, bar) => sum + bar.count, 0)).toBe(1);
  });
});

describe("날짜별 활동 접기", () => {
  // WHY: The audit's synthetic corpus histogram: 122 weekly UTC buckets, 9 with timestamps, 600 events 73 weeks in.
  const busyWeeks: Record<string, number> = {
    "2023-12-28": 3,
    "2024-02-01": 2,
    "2024-02-29": 12,
    "2024-03-14": 1,
    "2024-03-28": 15,
    "2025-05-22": 600,
    "2025-05-29": 2,
    "2026-04-02": 5,
    "2026-04-23": 1,
  };
  const weeks: Array<[string, number]> = Array.from({ length: 122 }, (_, index) => {
    const start = new Date(Date.parse("2023-12-28T00:00:00Z") + index * 604_800_000).toISOString();
    return [start, busyWeeks[start.slice(0, 10)] ?? 0];
  });
  const activity = activityBars(payload(weeks, 604_800), "Asia/Seoul");

  it("shows no empty bar by default and puts the busiest bar first", () => {
    expect(activity.bars).toHaveLength(122);
    expect(activity.bars.findIndex((bar) => bar === activity.busiest)).toBe(73);
    const folded = activityList(activity, false);
    expect(folded.bars.filter((bar) => bar.count === 0)).toHaveLength(0);
    expect(folded.bars.map((bar) => bar.count)).toEqual([600, 15, 12, 5, 3, 2, 2, 1, 1]);
    expect(folded.bars[0]).toBe(activity.busiest);
    expect(folded.bars[5]?.startMs).toBeLessThan(folded.bars[6]?.startMs ?? 0);
    expect([folded.foldedEmpty, folded.emptyTotal]).toEqual([113, 113]);
  });

  it("unfolds to every bar in date order without changing a count", () => {
    const unfolded = activityList(activity, true);
    expect(unfolded.bars).toEqual(activity.bars);
    expect([unfolded.foldedEmpty, unfolded.emptyTotal]).toEqual([0, 113]);
    expect(unfolded.bars.reduce((sum, bar) => sum + bar.count, 0)).toBe(641);
  });

  it("has nothing to fold when every bar has events", () => {
    const dense = activityBars(payload([["2026-10-20T04:00:00Z", 4]]), "utc");
    expect(activityList(dense, false)).toEqual({ bars: dense.bars, foldedEmpty: 0, emptyTotal: 0 });
  });
});
