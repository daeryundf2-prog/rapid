import { render } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { useAppStore } from "../../state/store";
import { rowTimeZone } from "../../utils/evidenceZone";
import { evidenceTime, exactEvidenceTime, formatGridTime, parseInstant } from "../../utils/time";
import { rowMatchesFilters } from "../filters/filterModel";
import { EMPTY_FILTERS } from "../filters/filterModel/state";
import { rowMatchesConditions } from "../filters/rowConditions";
import type { CatalogColumn } from "../flags/catalog";
import { EntryValue } from "../viewer/views/meta/EntryValue";
import { COLLECTIONS } from "./columns";
import { artifactsCollection } from "./columns/artifacts";
import { catalogColumn } from "./columns/families";
import { INSTALLED_PROGRAMS_COLUMNS } from "./columns/installedProgramsColumns";
import { timelineCollection } from "./columns/timeline";
import { USER_ACTIVITY_COLUMNS } from "./columns/userActivityColumns";

const KST = "Asia/Seoul";
const timeColumn = (key: string): CatalogColumn => ({ key, label: key, format: "time" });
const artifact = (type: string, details: Record<string, unknown>) =>
  artifactsCollection.mapRow({ artifact_type: type, path: "x", details }, 0, {
    ref: { id: "artifacts", kind: "windows-registry" },
  });

beforeEach(() => useAppStore.setState({ timezone: KST }));

describe("a time whose zone the source never records", () => {
  it.each([
    ["registry-network-profile", "last_connected_at", { timestamp_timezone: "local-unknown" }],
    ["usb-setupapi-device", "first_install_at", {}],
    ["task-scheduler-task", "registration_date", {}],
    ["kakaotalk-shared-picture", "download_time", {}],
    ["av-detection-log", "detected_at", { timestamp_timezone: "local-unknown" }],
    ["mobile-app", "installed_at", { installed_at_timezone: "local-unknown" }],
    [
      "media-image",
      "xmp_create_date",
      { timestamp: "2024-01-02T00:00:00Z", xmp_create_date_timezone: "local-unknown" },
    ],
  ])("%s %s keeps its digits in the cell and the CSV", (type, key, extra) => {
    const row = artifact(type, { [key]: "2024-01-02T09:00:00", ...extra });
    const column = catalogColumn(timeColumn(key));
    expect(column.format?.(row)).toBe("2024-01-02 09:00:00 현지(미확정)");
    expect(column.exportFormat?.(row)).toBe("2024-01-02 09:00:00 (현지 시각·시간대 미확정)");
    const extras = column.exportExtras?.map((entry) => entry.value(row)) ?? [];
    expect(extras.slice(0, 3)).toEqual(["", "", "현지 시각(시간대 미확정·환산 안 함)"]);
  });

  it("an offset in the value outranks the label", () => {
    const row = artifact("mobile-app", {
      installed_at: "2024-01-02T09:00:00+00:00",
      installed_at_timezone: "local-unknown",
    });
    expect(catalogColumn(timeColumn("installed_at")).format?.(row)).toBe("2024-01-02 18:00:00 KST");
  });

  it("the record view shows it as written, without a timeline window", () => {
    const fields = { last_connected_at: "2024-01-02T09:00:00", timestamp_timezone: "local-unknown" };
    const entry = { key: "last_connected_at", label: "마지막 연결", raw: fields.last_connected_at };
    const { container } = render(
      <EntryValue
        entry={{ ...entry, format: "time", aliases: [], fromDetails: true }}
        fields={fields}
        artifactType="registry-network-profile"
        runId="r"
      />,
    );
    expect(container.textContent).toBe("2024-01-02 09:00:00 (현지 시각·시간대 미확정)");
  });

  it("user activity quotes it under the zone the server names", () => {
    const column = USER_ACTIVITY_COLUMNS.find((entry) => entry.id === "other_time");
    const row = {
      other_time: "2024-03-05T08:00:00",
      other_time_label: "처음 설치 시각",
      other_time_zone: "local-unknown",
    };
    expect(column?.text(row as never, KST)).toBe("처음 설치 시각 2024-03-05 08:00:00 현지(미확정)");
  });
});

it("a search hit without a UTC instant shows the text the index kept", () => {
  const hit = (ts_wall: string, ts_zone: string | null = null) =>
    COLLECTIONS.search.mapRow(
      {
        doc_id: 1,
        collection: "files",
        locator: "/candidates/1",
        path: "a.txt",
        ts: null,
        ts_local: null,
        ts_wall,
        ts_zone,
      },
      0,
      { ref: { id: "search" } },
    );
  const shown = (ts_wall: string) => {
    const row = hit(ts_wall);
    return formatGridTime(row.timestamp, KST, rowTimeZone(row));
  };
  expect(shown("2025-05-28T14:00:00")).toBe("2025-05-28 14:00:00 현지(미확정)");
  expect(shown("2025-05-28")).toBe("2025-05-28 (날짜만 기록됨)");
  // WHY: evidence time: A day of a known zone is in the ranges that overlap it, as in the search itself.
  const range = { ...EMPTY_FILTERS, from: "2025-05-28T04:00:00Z", to: "2025-05-28T06:00:00Z" };
  expect(rowMatchesFilters(hit("2025-05-28", "UTC"), range, KST)).toBe(true);
  expect(rowMatchesFilters(hit("2025-05-28"), range, KST)).toBe(false);
});

describe("a day without a time of day", () => {
  it("no display zone moves it to another day", () => {
    expect(formatGridTime("2024-05-01", "America/New_York")).toBe("2024-05-01 (날짜만 기록됨)");
    expect(evidenceTime("2024-05-01", KST)).toBeNull();
    expect(exactEvidenceTime("2024-05-01", KST)).toMatchObject({ exactUtc: null, zoneStatus: "date-only" });
  });

  it("a timeline event of one is a day, met by its weekday only", () => {
    const row = timelineCollection.mapRow(
      { timestamp: "2024-05-01T00:00:00", timezone: "local-unknown", details: { time_precision: "date" } },
      0,
      { ref: { id: "timeline" } },
    );
    expect(row.timestamp).toBe("2024-05-01");
    expect(rowMatchesConditions(row, { offhours: true }, KST)).toBe(false);
    expect(rowMatchesConditions(row, { weekdays: ["wed"] }, "America/New_York")).toBe(true);
  });
});

it("text that is neither ISO nor names a zone is not read as the examiner's own clock", () => {
  expect(parseInstant("5/1/2024")).toBeNull();
  expect(formatGridTime("5/1/2024", KST)).toBe("5/1/2024");
  expect(parseInstant("3/5/2024 10:30:00 PM UTC")).toBeNull();
  expect(parseInstant("Wed, 01 May 2024 10:00:00 +0900")?.toISOString()).toBe("2024-05-01T01:00:00.000Z");
});

it("run counts of two sources are shown apart, never as one sum", () => {
  const column = INSTALLED_PROGRAMS_COLUMNS.find((entry) => entry.id === "run_count");
  const shown = (row: object) => column?.text(row as never, KST);
  expect(shown({ run_count: null, run_counts: { Prefetch: 5, UserAssist: 5 } })).toBe(
    "Prefetch 5 · UserAssist 5",
  );
  expect(shown({ run_count: 3 })).toBe("3");
});
