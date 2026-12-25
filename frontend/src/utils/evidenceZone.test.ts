// WHY: evidence time: @vitest-environment node
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { relatedSelection, relationReason } from "../features/actions/actionApi";
import { matchesColumnFilter } from "../features/filters/columnFilters";
import { rowMatchesFilters } from "../features/filters/filterModel";
import { EMPTY_FILTERS } from "../features/filters/filterModel/state";
import { rowMatchesConditions } from "../features/filters/rowConditions";
import { artifactsCollection } from "../features/grid/columns/artifacts";
import { timelineCollection } from "../features/grid/columns/timeline";
import { DAY_ONLY_REASON, recordPivots } from "../features/viewer/pivots";
import { groupConversations } from "../features/views/chat";
import { sortThumbs } from "../features/views/thumbnails";
import { detailTimeZone, rowTimeZone } from "./evidenceZone";
import { evidenceTime, formatGridTime, WALL_CLOCK_ZONES } from "./time";

const KST = "Asia/Seoul";
const artifact = (type: string, details: Record<string, unknown>, path = "x") =>
  artifactsCollection.mapRow({ artifact_type: type, path, details }, 0, {
    ref: { id: "artifacts", kind: "generic-documents" },
  });

describe("the zone of a document's own times", () => {
  // WHY: LibreOffice writes meta.xml dc:date as the author's local clock, without an offset.
  const written = "2024-05-01T10:00:00.120000000";
  const document = artifact("document-file", {
    modified_at: written,
    timestamps_without_zone: ["modified_at"],
  });

  it("a listed field stays the clock it was written on", () => {
    expect(rowTimeZone(document)).toBe("local-unknown");
    expect(formatGridTime(document.timestamp, KST, rowTimeZone(document))).toBe(
      "2024-05-01 10:00:00 현지(미확정)",
    );
    const details = { created_at: written, modified_at: "x", timestamps_without_zone: ["modified_at"] };
    expect(detailTimeZone(details, "document-file", "created_at", written)).toBeNull();
  });

  it("a field label names the zone of the row time taken from that field", () => {
    const row = artifact("x", { modified_at: "2024-05-01T10:00:00", modified_at_timezone: "local-unknown" });
    expect(rowTimeZone(row)).toBe("local-unknown");
    expect(detailTimeZone({}, "browser-history", "last_visited_local_at", "2024-05-01T10:00:00")).toBe(
      "local-unknown",
    );
  });

  it("the filters judge it by that clock too", () => {
    expect(rowMatchesConditions(document, { hours: "10-11" }, KST)).toBe(true);
    expect(rowMatchesConditions(document, { hours: "19-20" }, KST)).toBe(false);
    const range = { ...EMPTY_FILTERS, from: "2024-05-01T09:00:00Z", to: "2024-05-01T11:00:00Z" };
    expect(rowMatchesFilters(document, range, KST)).toBe(false);
    // WHY: evidence time: A row of an output written before setupapi rows had a zone label.
    const usb = artifact("usb-setupapi-device", {
      timestamp: "2024-03-05T08:00:00",
      first_install_at: "2024-03-05T08:00:00",
    });
    expect(rowMatchesConditions(usb, { hours: "08-09" }, KST)).toBe(true);
  });
});

describe("a recorded day has no minutes before and after it", () => {
  const day = timelineCollection.mapRow(
    { timestamp: "2024-03-18T00:00:00+00:00", timezone: "UTC", details: { time_precision: "date" } },
    0,
    { ref: { id: "timeline" } },
  );

  it("no window is opened around its midnight", () => {
    const pivot = recordPivots(day, "r").find((item) => item.id === "timeline-window");
    expect([pivot?.route, pivot?.reason]).toEqual([undefined, DAY_ONLY_REASON]);
    expect(relatedSelection(day, "time_window", 300)).toBeNull();
    expect(relationReason(day, "time_window")).toContain("날짜만");
  });
});

it("a recorded day is in every range that overlaps it", () => {
  const event = {
    timestamp: "2024-03-18T00:00:00+00:00",
    timezone: "UTC",
    details: { time_precision: "date" },
  };
  const day = timelineCollection.mapRow(event, 0, { ref: { id: "timeline" } });
  const inside = (from: string, to: string) => rowMatchesFilters(day, { ...EMPTY_FILTERS, from, to }, KST);
  expect(inside("2024-03-18T04:00:00Z", "2024-03-18T06:00:00Z")).toBe(true);
  expect(inside("2024-03-17T22:00:00Z", "2024-03-17T23:59:00Z")).toBe(false);
  expect(inside("2024-03-19T00:00:00Z", "2024-03-19T01:00:00Z")).toBe(false);
  const column = timelineCollection.columns.find((spec) => spec.id === "timestamp");
  if (!column) throw new Error("no time column");
  const filter = { col: "timestamp", op: ":" as const, value: "2024-03-18T04:00..2024-03-18T06:00" };
  expect(matchesColumnFilter(column, day, filter, "utc")).toBe(true);
  expect(matchesColumnFilter(column, day, { ...filter, value: "2024-03-19..2024-03-20" }, "utc")).toBe(false);
});

it("the console and the server read the same zone from a record", () => {
  // WHY: evidence time: Shared with tests/test_time_readings.py ZoneParityTests.
  const cases = JSON.parse(
    readFileSync(join(process.cwd(), "..", "tests", "fixtures", "evidence-zone-parity.json"), "utf8"),
  ) as {
    name: string;
    artifact_type: string;
    details: Record<string, unknown>;
    field?: string;
    local: boolean;
  }[];
  for (const { name, artifact_type, details, field, local } of cases) {
    const row = artifact(artifact_type, details);
    const zone = field ? detailTimeZone(details, artifact_type, field, details[field]) : rowTimeZone(row);
    expect(zone !== null && Object.hasOwn(WALL_CLOCK_ZONES, zone), name).toBe(local);
  }
});

describe("time order that does not depend on the examiner's PC", () => {
  const zone = process.env.TZ;
  afterEach(() => {
    if (zone === undefined) delete process.env.TZ;
    else process.env.TZ = zone;
  });
  const message = (id: string, timestamp: string) =>
    artifact("mobile-message", { conversation_id: "room", message_text: id, timestamp });
  const order = (...rows: ReturnType<typeof message>[]) => {
    const [conversation] = groupConversations(rows);
    return [conversation?.messages.map((entry) => entry.text).join(""), conversation?.lastTimestamp];
  };

  it("a message without a time does not stop the others from being ordered", () => {
    const [c, x, a, b] = [
      message("c", "2024-01-03T00:00:00Z"),
      message("x", ""),
      message("a", "2024-01-01T00:00:00Z"),
      message("b", "2024-01-02T00:00:00Z"),
    ];
    expect(order(c, x, a, b)).toEqual(["abcx", "2024-01-03T00:00:00Z"]);
    expect(order(x, b, a)).toEqual(["xab", "2024-01-02T00:00:00Z"]);
  });

  it("clocks an American spring night skips keep their order", () => {
    process.env.TZ = "America/New_York";
    const early = "2024-03-10T02:30:00";
    const late = "2024-03-10T03:15:00";
    expect(order(message("b", late), message("a", early))).toEqual(["ab", late]);
    const thumbs = [
      artifact("media-image", { timestamp: late }, "b"),
      artifact("media-image", { timestamp: early }, "a"),
    ];
    expect(sortThumbs(thumbs, "date-asc").map((row) => row.timestamp)).toEqual([early, late]);
  });
});

it("the fraction of a numeric time is that of the clock beside it", () => {
  expect(evidenceTime(1705282200.9996, "utc")?.local).toBe("2024-01-15 01:30:00.999");
  expect(evidenceTime(-0.25, "utc")?.local).toBe("1969-12-31 23:59:59.750");
});
