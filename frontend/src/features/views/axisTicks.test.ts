/** 시간 개요 띠 axis (F-tables): day / hour labels in the display zone instead of two end labels. */
import { describe, expect, it } from "vitest";
import {
  axisTicks,
  bucketAriaLabel,
  bucketLabel,
  clockChangeNote,
  rebucket,
  type TimeBucket,
  type TimelineHistogramPayload,
} from "./histogram";
import { stripBars } from "./timelineRange";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

function bars(startIso: string, size: number, count: number): TimeBucket[] {
  const start = Date.parse(startIso);
  return Array.from({ length: count }, (_, i) => ({
    startMs: start + i * size,
    endMs: start + (i + 1) * size,
    count: 1,
  }));
}

describe("axisTicks", () => {
  it("labels every day bar when there is room (KST midnights)", () => {
    const days = bars("2026-10-17T15:00:00Z", DAY, 9); // 10-18 00:00 KST …
    expect(axisTicks(days, "Asia/Seoul", 16).map((t) => t.label)).toEqual([
      "10-18",
      "10-19",
      "10-20",
      "10-21",
      "10-22",
      "10-23",
      "10-24",
      "10-25",
      "10-26",
    ]);
  });

  it("thins day labels to fit (every 2nd, 3rd … bar) and adds the year across years", () => {
    const days = bars("2026-12-20T15:00:00Z", DAY, 20);
    const ticks = axisTicks(days, "Asia/Seoul", 5);
    expect(ticks.length).toBeLessThanOrEqual(5);
    expect(ticks.map((t) => t.index)).toEqual([0, 4, 8, 12, 16]);
    expect(ticks[0]?.label).toBe("2026-12-21");
  });

  it("hour bars: clock-aligned labels, a midnight reads its date", () => {
    const hours = bars("2026-10-18T09:00:00Z", HOUR, 30); // 18:00 KST … next day 23:00
    const ticks = axisTicks(hours, "Asia/Seoul", 6);
    expect(ticks.map((t) => t.label)).toEqual(["18시", "10-19", "06시", "12시", "18시"]);
  });

  it("nothing without bars or room", () => {
    expect(axisTicks([], "UTC", 10)).toEqual([]);
    expect(axisTicks(bars("2026-01-01T00:00:00Z", DAY, 3), "UTC", 0)).toEqual([]);
  });
});

describe("histogram view in the display zone (not UTC)", () => {
  const payload: TimelineHistogramPayload = {
    total_events: 3,
    parsed_events: 3,
    unparsed_events: 0,
    bucket_seconds: 3600,
    bucket_count: 3,
    range_start: null,
    range_end: null,
    sources: [],
    buckets: [
      // 10-18 23:30 KST and 10-19 00:30 KST: one UTC day, two KST days.
      { index: 0, start: "2026-10-18T14:00:00Z", end: "2026-10-18T15:00:00Z", count: 1 },
      { index: 1, start: "2026-10-18T15:00:00Z", end: "2026-10-18T16:00:00Z", count: 1 },
      { index: 2, start: "2026-10-22T15:00:00Z", end: "2026-10-22T16:00:00Z", count: 1 },
    ],
  };

  it("day bars start at the display zone's midnight", () => {
    const kst = rebucket(payload, "day", "Asia/Seoul");
    expect(new Date(kst.buckets[0]?.startMs ?? 0).toISOString()).toBe("2026-10-17T15:00:00.000Z");
    expect(kst.buckets.map((b) => b.count)).toEqual([1, 1, 0, 0, 0, 1]);
    expect(rebucket(payload, "day").buckets.map((b) => b.count)).toEqual([2, 0, 0, 0, 1]);
  });

  it("labels read in the zone, the zone named in the bar's label", () => {
    const ms = Date.parse("2026-10-18T15:00:00Z");
    expect(bucketLabel(ms, "day", "Asia/Seoul")).toBe("2026-10-19");
    expect(bucketLabel(ms, "hour", "Asia/Seoul")).toBe("10-19 00시");
    expect(bucketLabel(ms, "hour", "Asia/Kolkata")).toBe("10-18 20:30");
    expect(bucketAriaLabel({ startMs: ms, endMs: ms + HOUR, count: 2 }, "hour", "Asia/Seoul")).toBe(
      "10-19 00시 ~ 10-19 01시 (KST): 2건",
    );
  });

  it("the strip keeps KST day bars", () => {
    const extent = { fromMs: Date.parse("2026-10-18T14:00:00Z"), toMs: Date.parse("2026-10-22T15:59:59Z") };
    const { granularity, buckets } = stripBars(payload, null, extent, "Asia/Seoul");
    expect(granularity).toBe("day");
    expect(axisTicks(buckets, "Asia/Seoul", 10)[0]?.label).toBe("10-18");
  });
});

describe("review P2-3: day bars never regroup UTC server buckets into the wrong zone day", () => {
  const dayPayload = (): TimelineHistogramPayload => ({
    total_events: 0,
    parsed_events: 0,
    unparsed_events: 0,
    bucket_count: 0,
    range_start: null,
    range_end: null,
    sources: [],
    bucket_seconds: 86_400,
    buckets: Array.from({ length: 90 }, (_, i) => {
      const start = Date.parse("2026-08-01T00:00:00Z") + i * DAY;
      return {
        index: i,
        start: new Date(start).toISOString(),
        end: new Date(start + DAY).toISOString(),
        count: new Date(start).toISOString().startsWith("2026-10-20") ? 10 : 0,
      };
    }),
  });

  it("KST: keeps the server's UTC day bucket (exact span, click range = bar)", () => {
    const { granularity, buckets } = rebucket(dayPayload(), "auto", "Asia/Seoul");
    expect(granularity).toBe("native");
    const bar = buckets.find((b) => b.count === 10);
    expect(bar && new Date(bar.startMs).toISOString()).toBe("2026-10-20T00:00:00.000Z");
    expect(bar && new Date(bar.endMs).toISOString()).toBe("2026-10-21T00:00:00.000Z");
  });

  it("UTC display zone: the same buckets still make day bars", () => {
    expect(rebucket(dayPayload(), "auto", "UTC").granularity).toBe("day");
  });

  it("hour server buckets regroup into KST midnights (no bucket straddles one)", () => {
    const start = Date.parse("2026-10-20T14:00:00Z");
    const payload: TimelineHistogramPayload = {
      total_events: 0,
      parsed_events: 0,
      unparsed_events: 0,
      bucket_count: 0,
      range_start: null,
      range_end: null,
      sources: [],
      bucket_seconds: 3600,
      buckets: Array.from({ length: 4 }, (_, i) => ({
        index: i,
        start: new Date(start + i * HOUR).toISOString(),
        end: new Date(start + (i + 1) * HOUR).toISOString(),
        count: 1,
      })),
    };
    const { granularity, buckets } = rebucket(payload, "day", "Asia/Seoul");
    expect(granularity).toBe("day");
    expect(buckets.map((b) => b.count)).toEqual([1, 3]);
  });
});

describe("review P3-5: half-hour zones keep hour axis labels", () => {
  it("Asia/Kolkata hour bars (all at :30) get labels", () => {
    const hours = bars("2026-10-20T00:00:00Z", HOUR, 24);
    const ticks = axisTicks(hours, "Asia/Kolkata", 8);
    expect(ticks.length).toBeGreaterThan(0);
    expect(ticks.every((t) => t.label.endsWith(":30"))).toBe(true);
    expect(axisTicks(hours, "Asia/Seoul", 8).length).toBe(8);
  });
});

describe("display-zone clock changes", () => {
  const tz = "America/New_York";
  it("keeps both 01:00 hours and names each offset at the fold", () => {
    const fold = bars("2025-11-02T04:00:00Z", HOUR, 4);
    expect(axisTicks(fold, tz, 8).map((t) => t.label)).toEqual(["11-02", "01시 EDT", "01시 EST", "02시"]);
    expect(bucketAriaLabel(fold[1] as TimeBucket, "hour", tz)).toContain("01시 EDT ~ 11-02 01시 EST");
    expect(clockChangeNote(fold, tz)).toContain("현지 시각 반복");
  });

  it.each([
    ["2025-03-07T05:00:00Z", 23],
    ["2025-10-31T04:00:00Z", 25],
  ] as const)("uses the real length of a New York day in the strip from %s", (iso, length) => {
    const hours = bars(iso, HOUR, 5 * 24);
    const data: TimelineHistogramPayload = {
      buckets: hours.map((b, index) => ({
        index,
        count: 1,
        start: new Date(b.startMs).toISOString(),
        end: new Date(b.endMs).toISOString(),
      })),
      bucket_seconds: 3600,
      bucket_count: hours.length,
      sources: [],
      total_events: hours.length,
      parsed_events: hours.length,
      unparsed_events: 0,
      range_start: null,
      range_end: null,
    };
    const { buckets } = stripBars(
      data,
      null,
      { fromMs: Date.parse(iso), toMs: Date.parse(iso) + 5 * DAY - 1 },
      tz,
    );
    const changed = buckets.find((b) => (b.endMs - b.startMs) / HOUR === length);
    expect(changed?.count).toBe(length);
    expect(buckets.reduce((n, b) => n + b.count, 0)).toBe(hours.length);
  });

  it("keeps the last hour before a missing local midnight inside its September 6 day bar", () => {
    const hours = bars("2025-09-07T03:00:00Z", HOUR, 2);
    const data: TimelineHistogramPayload = {
      total_events: 2,
      parsed_events: 2,
      unparsed_events: 0,
      bucket_count: hours.length,
      bucket_seconds: 3600,
      sources: [],
      range_start: null,
      range_end: null,
      buckets: hours.map((b, index) => ({
        index,
        count: b.count,
        start: new Date(b.startMs).toISOString(),
        end: new Date(b.endMs).toISOString(),
      })),
    };
    const { buckets } = rebucket(data, "day", "America/Santiago");
    const edge = Date.parse("2025-09-07T04:00:00Z"); // local clock jumps from 23:59 to 01:00
    expect(buckets).toEqual([
      { startMs: edge - DAY, endMs: edge, count: 1 },
      { startMs: edge, endMs: edge + 23 * HOUR, count: 1 },
    ]);
  });

  it("shows the missing hour as a clock change and draws no 02:00 bar", () => {
    const gap = bars("2025-03-09T06:00:00Z", HOUR, 2);
    expect(axisTicks(gap, tz, 8).map((t) => t.label)).toEqual(["01시", "03시"]);
    expect(bucketAriaLabel(gap[0] as TimeBucket, "hour", tz)).toContain("01시 EST ~ 03-09 03시 EDT");
    expect(clockChangeNote(gap, tz)).toContain("현지 시각 건너뜀");
  });
});
