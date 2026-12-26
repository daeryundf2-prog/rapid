import { afterEach, describe, expect, it } from "vitest";
import type { GridRow } from "../../../contracts/collection";
import {
  EMPTY_CATALOG_FOR_TESTS,
  type FamilyCatalog,
  normalizeCatalog,
  setCatalog,
} from "../../flags/catalog";
import fallbackJson from "../../flags/families.fallback.json";
import { sheetForRow } from "../../viewer/fieldSheets/catalog";
import { emptyColumnIds, uniformColumns } from "../gridUtils";
import type { ColumnSpec } from "../types";
import { artifactColumnsForKind, KIND_COLUMNS } from "./artifacts";
import { mixedSummaryColumns } from "./families";
import { COLLECTIONS } from "./index";

/** The catalogue the console ships with (generated from the backend YAML), not the vitest mock. */
const BUNDLED = normalizeCatalog(fallbackJson) as FamilyCatalog;

function row(kind: string, type: string, details: Record<string, unknown>): GridRow {
  return COLLECTIONS.artifacts.mapRow(
    { artifact_type: type, path: "C:/Windows/System32/config/SYSTEM", details, _kind: kind, _index: 1 },
    0,
    { ref: { id: "artifacts", kind } },
  );
}

const defaultKindColumns = (kind: string, types?: string[]): ColumnSpec[] =>
  artifactColumnsForKind(kind, types).filter((c) => c.id.startsWith("d:") && c.presets.includes("analysis"));

/** Default columns with nothing to show on these rows — what the examiner reads as empty space. */
const blankOn = (columns: ColumnSpec[], rows: GridRow[]): string[] =>
  columns
    .filter((c) => rows.every((r) => (c.format?.(r) ?? String(c.value(r) ?? "")).trim() === ""))
    .map((c) => c.header);

afterEach(() => setCatalog(null));

describe("why blank default columns survive the grid's auto-hide", () => {
  it("empty/uniform hiding needs every loaded row to agree: one row of a minority type keeps the column", () => {
    setCatalog(EMPTY_CATALOG_FOR_TESTS, "server");
    const columns = artifactColumnsForKind("windows-system");
    const candidates = columns.map((c) => c.id).slice(1);
    const appColumn = columns.find((c) => c.id === "d:application_name");
    expect(appColumn?.header).toBe("앱");
    const tasks = [
      row("windows-system", "task-scheduler-task", { task_uri: "\\a", source_size: 10 }),
      row("windows-system", "task-scheduler-task", { task_uri: "\\b", source_size: 11 }),
      row("windows-system", "task-scheduler-task", { task_uri: "\\c", source_size: 12 }),
    ];
    // Only WER rows carry application_name: with none loaded the column hides on its own …
    expect(emptyColumnIds(columns, tasks, { candidates })).toContain("d:application_name");
    // … but a single WER row among them makes it non-empty, and it is blank on every other row.
    // That is why a minority type's keys cannot be default columns of a mixed kind.
    const mixed = [...tasks, row("windows-system", "wer-report", { application_name: "excel.exe" })];
    expect(emptyColumnIds(columns, mixed, { candidates })).not.toContain("d:application_name");
    expect([...uniformColumns(columns, mixed, { candidates }).keys()]).not.toContain("d:application_name");
  });

  it("no kind layout shows the same column twice (two defs whose first details key is the same)", () => {
    setCatalog(EMPTY_CATALOG_FOR_TESTS, "server");
    for (const kind of Object.keys(KIND_COLUMNS)) {
      const ids = artifactColumnsForKind(kind).map((c) => c.id);
      expect(ids, kind).toEqual([...new Set(ids)]);
    }
  });
});

describe("windows-system: 25 artifact types, one of them (WER) owned the default columns", () => {
  const wer = () =>
    row("windows-system", "wer-report", {
      application_name: "EXCEL.EXE",
      application_path: "C:/Program Files/Office/EXCEL.EXE",
      fault_module_name: "ntdll.dll",
      event_time: "2026-03-04T05:06:07+00:00",
      report_id: "a1b2c3",
    });
  const others = () => [
    row("windows-system", "task-scheduler-task", {
      task_uri: "\\Microsoft\\Windows\\UpdateOrchestrator\\Reboot",
      source_size: 4096,
      modified_at: "2026-03-01T00:00:00+00:00",
      risk_flags: ["task-runs-script"],
    }),
    row("windows-system", "defender-support-log", {
      source_size: 128,
      modified_at: "2026-03-02T00:00:00+00:00",
    }),
    row("windows-system", "uwp-package", { modified_at: "2026-03-03T00:00:00+00:00" }),
    row("windows-system", "firewall-log", {
      source_size: 900,
      modified_at: "2026-03-03T10:00:00+00:00",
    }),
  ];

  it("defaults are the keys most types write; the WER keys stay one click away", () => {
    setCatalog(EMPTY_CATALOG_FOR_TESTS, "server");
    const defaults = defaultKindColumns("windows-system");
    expect(defaults.map((c) => c.header)).toEqual(["크기", "파일 수정(사본 기준)", "위험"]);
    expect(blankOn(defaults, others())).toEqual([]);
    const all = artifactColumnsForKind("windows-system").map((c) => c.header);
    expect(all).toEqual(expect.arrayContaining(["앱", "앱 경로", "오류 모듈", "이벤트 시각", "보고서 ID"]));
  });

  it("filtering 유형 to the WER rows brings the WER keys back (catalogue wer family)", () => {
    setCatalog(BUNDLED, "server");
    const columns = artifactColumnsForKind("windows-system", ["wer-report"]);
    const shown = columns.filter((c) => c.presets.includes("analysis"));
    const reads = (key: string) =>
      shown.some((c) => String(c.format?.(wer()) ?? c.value(wer()) ?? "").includes(key));
    expect(reads("EXCEL.EXE")).toBe(true);
    expect(reads("ntdll.dll")).toBe(true);
    expect(reads("C:/Program Files/Office/EXCEL.EXE")).toBe(true);
    // 보고서 ID is an aux column of the family: in the column menu, not a blank default elsewhere.
    expect(columns.some((c) => c.fieldKeys?.includes("report_id"))).toBe(true);
  });
});

describe("windows-filesystem: $MFT / USN records are the bulk, the signature columns were not theirs", () => {
  const records = () => [
    row("windows-filesystem", "mft-record", {
      file_path: "Users/dori/Desktop/secret.docx",
      record_number: 42,
      deleted_hint: true,
      timestamp: "2026-02-01T00:00:00+00:00",
    }),
    row("windows-filesystem", "usn-record", {
      file_path: "Users/dori/Desktop/secret.docx",
      reason_flags: ["FILE_DELETE", "CLOSE"],
      deleted_hint: true,
      timestamp: "2026-02-01T00:00:01+00:00",
    }),
    row("windows-filesystem", "recycle-bin-entry", {
      original_path: "C:/Users/dori/Desktop/old.xlsx",
      deleted_at: "2026-01-09T00:00:00+00:00",
    }),
  ];

  it("defaults read the record's own file, change reason and deletion state", () => {
    setCatalog(EMPTY_CATALOG_FOR_TESTS, "server");
    const defaults = defaultKindColumns("windows-filesystem");
    expect(defaults.map((c) => c.header)).toEqual(["대상 경로", "변경 사유", "삭제 추정"]);
    const [mft, usn, recycle] = records();
    expect(defaults[0]?.format?.(mft as GridRow)).toBe("Users/dori/Desktop/secret.docx");
    expect(defaults[0]?.format?.(recycle as GridRow)).toBe("C:/Users/dori/Desktop/old.xlsx");
    expect(defaults[1]?.format?.(usn as GridRow)).toContain("FILE_DELETE");
    expect(defaults[2]?.format?.(mft as GridRow)).toBe("삭제 추정");
    // 대상 경로 is filled on every record row; no default column is blank across all of them.
    expect(blankOn([defaults[0] as ColumnSpec], records())).toEqual([]);
  });

  it("the file-signature-mismatch 유형 filter now shows its catalogue family", () => {
    // 이 유형에는 카탈로그 계열이 생겼다(windows_depth.yaml `file-signature-mismatch`).
    // 계열이 있으면 familyForTypes 가 이기므로 TYPE_FAMILY_COLUMNS 의 임시 열 묶음은
    // 더 이상 쓰이지 않는다. 계열 쪽이 넓다 — 실제 내용 종류와 불일치 갈래까지 보여준다.
    setCatalog(BUNDLED, "server");
    const mismatch = row("windows-filesystem", "file-signature-mismatch", {
      source_path: "C:/e/report.png",
      actual_extension: ".png",
      detected_content_label: "JPEG 이미지",
      mismatch_class_label: "같은 갈래(흔한 혼동)",
      detected_content_category: "이미지",
      mismatch_direction: "magic-not-expected-for-extension",
      detected_content_basis: "magic",
      signature_hex: "ffd8ffe0",
      source_size: 2048,
      source_file_mtime: "2026-01-01T00:00:00+00:00",
    });
    const shown = defaultKindColumns("windows-filesystem", ["file-signature-mismatch"]);
    const headers = shown.map((c) => c.header);
    // 분석관이 먼저 봐야 하는 것: 무슨 확장자인데 실제로는 무엇이고, 위장 후보인가.
    expect(headers.slice(0, 5)).toEqual([
      "파일 경로",
      "파일 확장자",
      "실제 내용 종류",
      "불일치 갈래",
      "실제 내용 갈래",
    ]);
    expect(blankOn(shown, [mismatch])).toEqual([]);
  });
});

describe("windows-os-account: service · device · privilege rows outnumber the SAM accounts", () => {
  const rows = () => [
    row("windows-os-account", "windows-service-config", {
      service_name: "Spooler",
      display_name: "Print Spooler",
      key: "HKLM\\SYSTEM\\ControlSet001\\Services\\Spooler",
      risk_flags: ["service-image-path-unquoted"],
    }),
    row("windows-os-account", "windows-mounted-device", {
      device_id: "USBSTOR#Disk&Ven_SanDisk",
      key: "HKLM\\SYSTEM\\MountedDevices\\\\DosDevices\\E:",
      risk_flags: ["mounted-device-history"],
    }),
    row("windows-os-account", "windows-privilege-assignment", {
      privilege: "SeDebugPrivilege",
      key: "SECURITY\\Policy\\PolAdtEv",
      risk_flags: ["privilege-assigned-to-non-admin"],
    }),
  ];

  it("defaults name what the row is about and the key it came from", () => {
    setCatalog(EMPTY_CATALOG_FOR_TESTS, "server");
    const defaults = defaultKindColumns("windows-os-account");
    expect(defaults.map((c) => c.header)).toEqual(["계정·대상", "키", "위험"]);
    expect(blankOn(defaults, rows())).toEqual([]);
    const [service, device, privilege] = rows();
    expect(defaults[0]?.format?.(service as GridRow)).toBe("Spooler");
    expect(defaults[0]?.format?.(device as GridRow)).toBe("USBSTOR#Disk&Ven_SanDisk");
    expect(defaults[0]?.format?.(privilege as GridRow)).toBe("SeDebugPrivilege");
    expect(defaults[1]?.format?.(service as GridRow)).toContain("Services\\Spooler");
  });

  it("the SAM columns come back on the SAM 유형 filter (catalogue family, or both SAM families)", () => {
    setCatalog(BUNDLED, "server");
    const account = row("windows-os-account", "windows-sam-account", {
      user_name: "dori",
      rid: 1001,
      last_logon_at: "2026-02-03T04:05:06+00:00",
      logon_count: 7,
    });
    const reads = (types: string[], text: string) =>
      defaultKindColumns("windows-os-account", types).some((c) =>
        String(c.format?.(account) ?? c.value(account) ?? "").includes(text),
      );
    expect(reads(["windows-sam-account"], "dori")).toBe(true);
    expect(reads(["windows-sam-account"], "1001")).toBe(true);
    // Accounts + groups together span two catalogue families: TYPE_FAMILY_COLUMNS.sam answers.
    const both = defaultKindColumns("windows-os-account", ["windows-sam-account", "windows-sam-group"]);
    expect(both.map((c) => c.header)).toEqual(["계정", "RID", "마지막 로그온", "로그온 수"]);
    expect(both[0]?.format?.(account)).toBe("dori");
    expect(both[3]?.value(account)).toBe(7);
  });
});

describe("KIND_COLUMNS entries of kinds a catalogue family claims", () => {
  // The claim behind "dead keys": a family listing the kind wins (familyForKind), so the fallback
  // list never runs. True only while every type of the kind is in that one family — a 유형 filter
  // spanning families (every one of these kinds has one) falls back to KIND_COLUMNS.
  const crossFamily: Record<string, string[]> = {
    browser: ["browser-history", "browser-cookie"],
    "cloud-export": ["cloud-activity", "cloud-mail"],
    "mobile-export": ["mobile-message", "mobile-correlation-summary"],
    "recent-files": ["recent-shortcut", "jumplist-entry"],
    "windows-execution": ["amcache-entry", "srum-network-usage"],
    "windows-prefetch": ["prefetch-file", "prefetch-reference"],
    "windows-registry": ["registry-run-key", "windows-registry-summary"],
    "windows-shellbags": ["shellbag-entry", "shellbag-hive-summary"],
  };

  it("stay in use: a 유형 filter across families reads them", () => {
    setCatalog(BUNDLED, "server");
    for (const [kind, types] of Object.entries(crossFamily)) {
      const expected = (KIND_COLUMNS[kind] ?? []).map((d) => d.header);
      expect(expected.length, kind).toBeGreaterThan(0);
      const headers = artifactColumnsForKind(kind, types)
        .filter((c) => c.id.startsWith("d:"))
        .map((c) => c.header);
      expect(headers, `${kind} ${types.join("+")}`).toEqual(expected);
    }
  });

  it("media-image has none: every type of the kind is in the family that claims it", () => {
    setCatalog(BUNDLED, "server");
    expect(KIND_COLUMNS["media-image"]).toBeUndefined();
    const types = ["media-image", "media-video", "media-audio", "media-image-unreadable"];
    const headers = artifactColumnsForKind("media-image", types).map((c) => c.header);
    // The catalogue family layout, the same one the kind node shows without a 유형 filter.
    expect(headers).toEqual(artifactColumnsForKind("media-image").map((c) => c.header));
    // 해상도 한 칸은 가로·세로 두 칸으로 갈라졌다: 그래야 cf=width>1000 같은 숫자 필터가 된다.
    expect(headers).toContain("가로");
    expect(headers).toContain("세로");
    expect(headers).not.toContain("해상도");
  });
});

describe("$MFT rows: the size is that of the file, not of its FILE record", () => {
  const file = row("windows-filesystem", "mft-record", {
    file_path: "\\plans\\a.docx",
    file_size: 123_457,
    file_attribute_names: ["HIDDEN", "SYSTEM"],
    used_size: 416,
    allocated_size: 1024,
  });

  it("column and record sheet read file_size and file_attribute_names", () => {
    setCatalog(BUNDLED, "server");
    const columns = artifactColumnsForKind("windows-filesystem", ["mft-record"]);
    const read = (header: string) => columns.find((c) => c.header === header)?.value(file);
    expect([read("크기"), read("FILE 레코드 사용 크기")]).toEqual([123_457, 416]);
    expect(String(read("파일 속성"))).toContain("HIDDEN");
    const sheet = sheetForRow(file).core.filter((field) => ["크기", "파일 속성"].includes(field.label));
    expect(sheet.map((field) => field.key)).toEqual([
      ["file_size"],
      ["file_attribute_names", "file_attributes"],
    ]);
  });
});

describe("summary columns of every artifact", () => {
  const text = (id: string, r: GridRow) =>
    mixedSummaryColumns()
      .find((c) => c.id === id)
      ?.format?.(r);

  it("an EXIF time reads as a local time of undetermined zone, never as the header's KST", () => {
    setCatalog(BUNDLED, "server");
    const photo = row("media-image", "media-image", { exif_datetime_original: "2026:04:24 09:30:00" });
    expect(text("sum:time", photo)).toMatch(/: 2026-04-24 09:30:00 현지\(미확정\)$/);
  });

  it("a tally reads as names with their counts, never as JSON", () => {
    setCatalog(BUNDLED, "server");
    const visits = row("browser", "browser-ai-usage", {
      ai_service_counts: [
        { value: "ChatGPT", count: 2 },
        { value: "Gemini", count: 1 },
      ],
    });
    expect(text("sum:main", visits)).toMatch(/: ChatGPT 2, Gemini 1$/);
  });
});
