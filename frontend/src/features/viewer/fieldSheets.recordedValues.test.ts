import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { recordLayout } from "./fieldSheets";

function shown(type: string, details: Record<string, unknown>): Record<string, unknown> {
  const row: GridRow = {
    rowKey: "artifacts:k:/artifacts/1",
    ref: { collection: "artifacts", kind: "k", locator: "/artifacts/1" },
    title: "t",
    sourcePath: "C:/e/src.bin",
    timestamp: null,
    artifactType: type,
    provider: null,
    sha256: null,
    reviewStatus: null,
    tags: [],
    fields: { details },
  };
  return Object.fromEntries(recordLayout(row).core.map((entry) => [entry.label, entry.raw]));
}

const ALICE = "S-1-5-21-1-2-3-1001";

describe("values as the record means them", () => {
  it("names Windows 11 first and keeps the registry's product name", () => {
    const current = shown("windows-os-version", {
      os_name: "Windows 11 Pro",
      product_name: "Windows 10 Pro",
      current_build: "22631",
    });
    expect(current.제품).toBe("Windows 11 Pro");
    expect(current["제품 이름(레지스트리 기록)"]).toBe("Windows 10 Pro");
    const older = shown("windows-os-version", { product_name: "Windows 10 Pro" });
    expect(older.제품).toBeUndefined();
    expect(older["제품 이름(레지스트리 기록)"]).toBe("Windows 10 Pro");
  });

  it("takes the SID of the account shown, never the empty S-1-0-0", () => {
    const sid = (details: Record<string, unknown>) => shown("eventlog-event", details)["사용자 SID"];
    const created = { TargetUserSid: "S-1-0-0", SubjectUserSid: ALICE };
    expect(sid({ event_id: "4688", event_data: created })).toBe(ALICE);
    expect(sid({ event_id: "4688", event_data: { TargetUserSid: "S-1-0-0" } })).toBeUndefined();
    const other = { TargetUserSid: "S-1-5-18", SubjectUserSid: "S-1-0-0" };
    expect(
      sid({
        event_id: "4688",
        user_name: "alice",
        user_name_source: "SubjectUserName",
        event_data: other,
      }),
    ).toBeUndefined();
  });

  it("labels the account and process that wrote the record", () => {
    const row = shown("eventlog-event", {
      event_id: "1",
      process_id: "6700",
      process_id_source: "event-data",
      record_process_id: "2500",
      record_user_sid: "S-1-5-18",
    });
    expect(row["프로세스 ID"]).toBe("6700");
    expect(row["프로세스 ID 출처"]).toBe("event-data");
    expect(row["기록한 프로세스 ID"]).toBe("2500");
    expect(row["기록한 계정 SID"]).toBe("S-1-5-18");
  });
});
