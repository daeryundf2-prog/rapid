import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { setCatalog } from "../flags/catalog";
import { FALLBACK_CATALOG } from "../flags/fallbackCatalog";
import { catalogColumn } from "../grid/columns/families";
import { recordLayout } from "./fieldSheets";

function rowOf(type: string, details: Record<string, unknown>): GridRow {
  return {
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
}

function shown(type: string, details: Record<string, unknown>): Record<string, unknown> {
  const row = rowOf(type, details);
  return Object.fromEntries(recordLayout(row).core.map((entry) => [entry.label, entry.raw]));
}

const ALICE = "S-1-5-21-1-2-3-1001";

it.each([
  [
    "recycle-bin-entry",
    [
      "original_path_in_evidence",
      "presence_note_ko",
      "paired_payload_candidates",
      "recovered_folder_files",
      "recycle_body_note_ko",
      "paired_payload_hash_note_ko",
    ],
  ],
  ["shimcache-schema-entry", ["cache_header_note_ko"]],
  ["email-message", ["index_note_ko", "page_checksum", "page_checksum_note_ko"]],
])("the record of a %s names its extra fields as the list does", (type, keys) => {
  const family = FALLBACK_CATALOG.families.find(
    ({ types, prefixes }) => types.includes(type) || prefixes?.some((prefix) => type.startsWith(prefix)),
  );
  const row = rowOf(type, Object.fromEntries(keys.map((key) => [key, "x"])));
  const { other, provenance } = recordLayout(row);
  for (const key of keys) {
    const label = family?.aux_columns.find((column) => column.key === key)?.label;
    expect(label).toBeTruthy();
    expect([...other, ...provenance].find((entry) => entry.key === key)?.label).toBe(label);
  }
});

it.each([
  ["possibly-reused", "대응 본문 파일이 덮였을 가능성(다른 삭제 파일과 저장 자리가 겹침, 순서 확인 안 됨)"],
  ["reused", "대응 본문 파일의 저장 자리를 나중에 다른 파일이 씀(원래 내용 아님)"],
  ["partly-reused", "대응 본문 파일의 저장 자리 일부를 나중에 다른 파일이 씀(그 부분은 원래 내용 아님)"],
  ["incomplete-copy", "대응 본문 파일을 이미지에서 끝까지 꺼내지 못함(사본이 불완전함)"],
  ["unreadable", "대응 본문 파일을 읽지 못함"],
  ["ambiguous", "이름이 같은 $I나 $R가 여럿이라 어느 파일의 본문인지 알 수 없음"],
])("says in the list and the record that a recycled file is %s", (status, said) => {
  setCatalog(FALLBACK_CATALOG, "server");
  try {
    const row = rowOf("recycle-bin-entry", { recycle_body_status: status });
    const entry = recordLayout(row).core.find((candidate) => candidate.label === "본문 상태");
    expect(entry?.valueLabel).toBe(said);
    const family = FALLBACK_CATALOG.families.find(({ id }) => id === "recycle");
    const def = family?.core_columns.find(({ key }) => key === "recycle_body_status");
    expect(def && catalogColumn(def).format?.(row)).toBe(said);
  } finally {
    setCatalog(null);
  }
});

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
