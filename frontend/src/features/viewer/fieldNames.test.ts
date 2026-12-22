import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { FALLBACK_CATALOG } from "../flags/fallbackCatalog";
import { summarizeArtifact } from "../grid/columns/artifactSummary";
import { readColumn } from "../grid/columns/families";
import { recordLayout } from "./fieldSheets";

/** WHY: evidence rows as the collectors write them: the names below are copied from emitted rows, not from the console. */
const SAM_ACCOUNT = {
  user_name: "Guest",
  rid: 501,
  acb_flags: 533,
  acb_flags_hex: "0x0215",
  acb_flag_names: ["ACB_DISABLED", "ACB_NORMAL"],
  acb_flag_labels_ko: ["사용 안 함", "일반 계정"],
};
const SAM_GROUP = {
  group_name: "Users",
  rid: 545,
  member_sids: ["S-1-5-4", "S-1-5-21-1-2-3-1001"],
  member_names: ["", "kim"],
};
const LNK = {
  target_path: "C:\\a.txt",
  tracker_data: {
    droid_volume_identifier: "12345678-1234-5678-90ab-cdef12345678",
    droid_file_identifier: "87654321-09ba-dcfe-1032-547698badcfe",
    birth_droid_volume_identifier: "89abcdef-4567-0123-1032-547698badcfe",
    birth_droid_file_identifier: "0df0ad0b-1234-5678-aabb-ccddeeff0011",
    droid_file_mac_address: "00:0c:29:aa:bb:cc",
  },
};
const USN = {
  file_path: "deleted.txt",
  reason: "FILE_DELETE",
  file_attributes: 32,
  file_attribute_names: ["ARCHIVE"],
};

function sheetValue(type: string, details: Record<string, unknown>, label: string): unknown {
  const row = {
    rowKey: "r",
    ref: { collection: "artifacts", kind: "k", locator: "/artifacts/1" },
    title: "t",
    sourcePath: "C:/e/src.bin",
    artifactType: type,
    tags: [],
    fields: { details },
  } as unknown as GridRow;
  return recordLayout(row).core.find((entry) => entry.label === label)?.raw;
}

function columnValue(type: string, details: Record<string, unknown>, label: string): unknown {
  const family = FALLBACK_CATALOG.families.find((item) => item.types.includes(type));
  const column = [...(family?.core_columns ?? []), ...(family?.aux_columns ?? [])].find(
    (c) => c.label === label,
  );
  return column ? readColumn(details, column)?.value : undefined;
}

describe("console field names are the names the collectors write", () => {
  it.each([
    ["windows-sam-account", SAM_ACCOUNT, "계정 플래그(UAC)", SAM_ACCOUNT.acb_flag_labels_ko],
    ["windows-sam-group", SAM_GROUP, "구성원 SID", SAM_GROUP.member_sids],
    ["recent-shortcut", LNK, "Droid 볼륨 ID", LNK.tracker_data.droid_volume_identifier],
    ["recent-shortcut", LNK, "Droid 파일 ID", LNK.tracker_data.droid_file_identifier],
    ["recent-shortcut", LNK, "최초 Droid 볼륨 ID", LNK.tracker_data.birth_droid_volume_identifier],
    ["recent-shortcut", LNK, "최초 Droid 파일 ID", LNK.tracker_data.birth_droid_file_identifier],
    ["usn-record", USN, "파일 속성", USN.file_attribute_names],
  ] as const)("%s %# %s", (type, details, label, expected) => {
    expect(sheetValue(type, details, label)).toEqual(expected);
    expect(columnValue(type, details, label)).toEqual(expected);
  });

  it("reads the rule of a built-in detection from its nested object", () => {
    const details = {
      rule: { title: "T", id: "RT-1", level: "high", mitre_tags: ["attack.t1059"], description: "D" },
    };
    const read = (label: string) => columnValue("eventlog-detection", details, label);
    expect(["탐지 규칙", "규칙 ID", "탐지 심각도", "규칙 설명"].map(read)).toEqual([
      "T",
      "RT-1",
      "high",
      "D",
    ]);
  });

  it("titles a row with its own identity, not with the source file", () => {
    const title = (type: string, details: Record<string, unknown>) =>
      summarizeArtifact(type, details, "C:/e/SOURCE").title;
    expect(title("windows-sam-group", SAM_GROUP)).toBe("Users");
    expect(title("registry-user-activity", { key: "HKCU\\Software\\X" })).toBe("HKCU\\Software\\X");
    expect(title("shellbag-entry", { shell_path: "E:\\ALPHA", source_key_path: "BagMRU\\0" })).toBe(
      "E:\\ALPHA",
    );
    expect(title("usn-record", USN)).toBe("deleted.txt");
  });
});
