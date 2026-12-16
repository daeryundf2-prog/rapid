import { describe, expect, it } from "vitest";
import { exactEvidenceTime, parseInstant, utcTicksOf } from "./time";

describe("impossible evidence dates never become confirmed instants", () => {
  it.each([
    "2024-02-30T01:02:03Z",
    "2023-02-29T01:02:03Z",
    "2024-04-31T01:02:03+09:00",
    "2024-04-30T24:00:00Z",
    "2024-04-30T01:02:03+09:75",
  ])("does not roll %s to a different instant", (raw) => {
    expect([parseInstant(raw), utcTicksOf(raw), exactEvidenceTime(raw, "Asia/Seoul")]).toEqual([
      null,
      null,
      null,
    ]);
  });

  it("does not present an impossible wall clock as a recorded local time", () => {
    expect(exactEvidenceTime("2024-02-30T01:02:03", "utc", { sourceZone: "local-unknown" })).toBeNull();
  });

  it("still preserves real leap days and source fractions across the date boundary", () => {
    const raw = "2024-02-29T01:02:03.1234567+09:00";
    const utc = "2024-02-28T16:02:03.1234567Z";
    expect(exactEvidenceTime(raw, "Asia/Seoul")?.exactUtc).toBe(utc);
    expect(utcTicksOf(raw)).toEqual(utcTicksOf(utc));
  });
});
