import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { parseHash, serializeRoute } from "../../router";
import { setCatalog } from "../flags/catalog";
import { FALLBACK_CATALOG } from "../flags/fallbackCatalog";
import { CSV_BOM, CSV_MAX_ROWS, csvCell } from "../review/csv";
import { analysisCollection } from "./columns/analysis";
import { artifactsCollection } from "./columns/artifacts";
import { makeRef, makeRow } from "./columns/common";
import { filesCollection } from "./columns/files";
import { timelineCollection } from "./columns/timeline";
import { draftColumns, draftCsv, draftRow, draftSelection } from "./reportDraft";

beforeEach(() => setCatalog(FALLBACK_CATALOG));
afterEach(() => setCatalog(null));

const fixture = (type: string, d: Record<string, unknown>, index = 1) =>
  artifactsCollection.mapRow(
    {
      artifact_type: type,
      details: d,
      _index: index,
      _kind: "test",
      path: "/preview/copy",
      artifact_record: {
        source: {
          source_id: "fixture-A",
          source_path: "/source/서울/item",
          hashes: { sha256: "a".repeat(64) },
        },
      },
    },
    0,
    { ref: { id: "artifacts" } },
  );
const now = "2026-12-09T00:00:00.001024Z";

describe("report draft", () => {
  it.each([
    [
      "kakaotalk-message",
      { sent_at: now, sender: "sender-A", recipient: "receiver-B", body: "synthetic message" },
      "sender-A",
      "synthetic message",
    ],
    ["mobile-call", { timestamp: now, phone_number: "test-A", duration_seconds: 0 }, "test-A", "0"],
    [
      "mobile-contact",
      { timestamp: now, contact_name: "test-A", phone_number: "010-0000-0000" },
      "test-A",
      "010-0000-0000",
    ],
    [
      "mobile-message",
      { timestamp: now, sender: "test-A", deleted_state: "live", message_text_preview: "글" },
      "test-A",
      "글",
    ],
    [
      "mobile-message",
      { timestamp: now, service: "SMS", sender: "synth-B", message_text_preview: "text-1" },
      "synth-B",
      "text-1",
    ],
    [
      "phone-link-message",
      { timestamp: now, counterpart: "synth-P", message_kind: "MMS", message_text_preview: "text-2" },
      "synth-P",
      "text-2",
    ],
    [
      "browser-visit",
      { timestamp: now, url: "https://example.invalid/a", profile: "synth-C" },
      "synth-C",
      "example.invalid",
    ],
    [
      "mobile-location",
      { timestamp: now, device_name: "synth-D", latitude: 0, longitude: -1 },
      "synth-D",
      "-1",
    ],
    [
      "media-image",
      { exif_datetime_original: now, exif_model: "synth-E", gps_latitude: 37.1 },
      "synth-E",
      "37.1",
    ],
    ["mobile-screen-time", { timestamp: now, device_name: "synth-F", app_name: "App-1" }, "synth-F", "App-1"],
    [
      "recycle-bin-entry",
      { deleted_at: now, sid_hint: "synth-G", original_path: "/original/A" },
      "synth-G",
      "/original/A",
    ],
    [
      "mft-record",
      { timestamp: now, file_path: "/item-A", in_use: false, sequence_number: 7 },
      "/item-A",
      "false",
    ],
    [
      "registry-value",
      { last_written_at: now, key_path: "HKCU/key", user_sid: "synth-H" },
      "synth-H",
      "HKCU/key",
    ],
    [
      "eventlog-event",
      { event_created_at: now, subject_user_name: "synth-I", event_id: 1102 },
      "synth-I",
      "1102",
    ],
  ] as const)("projects %s with the catalogue's aliases and original time", (type, details, who, what) => {
    const output = draftRow(fixture(type, details), "run-A");
    expect(output.who).toContain(who);
    expect(output.summary).toContain(what);
    expect(output.time).toContain(now);
    if ("service" in details || "message_kind" in details) expect(output.type).toContain("문자");
  });
  it.each([
    ["browser-download", "started_at", "user", "target_path"],
    ["document-metadata-risk", "created_at", "author", "document_family"],
    ["archive-file-inventory", "source_file_mtime", "source_path", "archive_format"],
    ["file-signature-mismatch", "source_file_mtime", "source_path", "actual_extension"],
    ["windows-usb-device", "first_install_at", "friendly_name", "serial_number"],
    ["recent-shortcut", "target_created_at", "target_path", "volume_label"],
    ["jumplist-entry", "destlist_last_modified_at", "application_name", "destlist_path"],
    ["eventlog-logon-session", "started_at", "user_name", "session_status"],
    ["eventlog-detection", "event_created_at", "rule_id", "rule_title"],
    ["cloud-sync-file", "timestamp", "actor", "item_path"],
    ["ntfs-timestamp-mismatch", "si_created_at", "path", "reason"],
    ["prefetch-reference", "last_run_at", "executable_hint", "referenced_path"],
  ])("projects only the selected metadata for %s", (type, time, who, what) => {
    const row = fixture(type, {
      [time]: now,
      [who]: "synthetic actor",
      [what]: "synthetic fact",
      password: "MUST_NOT_EXPORT",
      command_line_arguments: "MUST_NOT_EXPORT",
      source_url: "MUST_NOT_EXPORT",
      message_body: "MUST_NOT_EXPORT",
      matched_fields: { raw: "MUST_NOT_EXPORT" },
    });
    const result = draftRow(row, "run-A");
    expect(result.time).toContain(now);
    if (type === "file-signature-mismatch") expect(result.time).toContain("사본");
    expect(result.who).toContain("synthetic actor");
    expect(result.summary).toContain("synthetic fact");
    expect(draftCsv([row], draftColumns("run-A", undefined, FALLBACK_CATALOG))).not.toContain(
      "MUST_NOT_EXPORT",
    );
  });
  it.each([
    ["jumplist-automatic", { entry_hint: "MUST_NOT_EXPORT" }],
    ["recent-shortcut", { entry_hint: "MUST_NOT_EXPORT" }],
    ["browser-download", { current_path: "MUST_NOT_EXPORT", received_bytes: "MUST_NOT_EXPORT" }],
    ["mobile-call", { message_text_preview: "MUST_NOT_EXPORT" }],
    ["mobile-location", { product_version: "MUST_NOT_EXPORT" }],
    ["registry-value", { value_data: "MUST_NOT_EXPORT", activity_value: "MUST_NOT_EXPORT" }],
    ["kakaotalk-message", { deleted_state: "deleted", body: "MUST_NOT_EXPORT" }],
    ["mobile-message", { recovery: { method: "recovered" }, message_text_preview: "MUST_NOT_EXPORT" }],
  ] as const)("does not substitute ambiguous or recovered content in %s", (type, fields) => {
    const row = fixture(type, fields);
    const report = draftRow(row, "run-A");
    expect(report.summary + report.who).not.toContain("MUST_NOT_EXPORT");
    expect(draftCsv([row], draftColumns("run-A", undefined, FALLBACK_CATALOG))).not.toContain(
      "MUST_NOT_EXPORT",
    );
  });
  it("distinguishes an AppID hint from the actual jump-list target", () => {
    const fields = { application_id_hash: "5f7b5f1e01b83767", entry_hint: "5f7b5f1e01b83767" };
    const row = draftRow(fixture("jumplist-automatic", fields), "run-A");
    expect(row.who).toContain(fields.application_id_hash);
    expect(row.summary).not.toContain(fields.entry_hint);
    const target = draftRow(fixture("jumplist-entry", { ...fields, target_path: "/target" }), "run-A");
    expect(target.summary).toContain("/target");
  });
  it("keeps recovered memory text out of generic summaries even if it is the raw grid title", () => {
    const row = fixture("kakaotalk-memory-message-residue", {
      message: "MUST_NOT_EXPORT",
      source_table: "memory",
      source_row_id: 0,
      timestamp: now,
    });
    expect(row.title).toContain("MUST_NOT_EXPORT");
    const out = draftRow(row, "r");
    expect(out.location).toContain("행: 0");
    expect(out.time).toContain(now);
    expect(draftCsv([row], draftColumns("r", undefined, FALLBACK_CATALOG))).not.toContain("MUST_NOT_EXPORT");
  });
  it("never uses unclassified raw titles as a substitute for an approved report field", () => {
    const row = fixture("future-artifact", { password: "MUST_NOT_EXPORT" });
    row.title = "MUST_NOT_EXPORT";
    expect(draftRow(row, "r").summary).not.toContain("MUST_NOT_EXPORT");
    expect(draftCsv([row], draftColumns("r", undefined, FALLBACK_CATALOG))).not.toContain("MUST_NOT_EXPORT");
  });
  it("does not reintroduce sensitive artifact text through a timeline target or generated summary", () => {
    const row = timelineCollection.mapRow(
      {
        timestamp: now,
        record_index: 3,
        source: "artifacts",
        event_type: "message-residue",
        summary: "MUST_NOT_EXPORT",
        details: {
          artifact_type: "kakaotalk-memory-message-residue",
          source_record: { output: "memory.json", row_index: 0 },
        },
      },
      0,
      { ref: { id: "timeline" } },
    );
    row.fields.targetTitle = "MUST_NOT_EXPORT";
    const out = draftRow(row, "r");
    expect(out.output).toContain("원행 번호: 0");
    expect(out.type).toContain("message-residue");
    expect(draftCsv([row], draftColumns("r", undefined, FALLBACK_CATALOG))).not.toContain("MUST_NOT_EXPORT");
  });
  it("requires a complete recovery context before exposing an ordinary message excerpt", () => {
    const row = fixture("kakaotalk-message", { body: "MUST_NOT_EXPORT", sender: "sender-A" });
    row.fields.detailsOmitted = ["recovery"];
    expect(draftRow(row, "r").who).toContain("sender-A");
    expect(draftCsv([row], draftColumns("r", undefined, FALLBACK_CATALOG))).not.toContain("MUST_NOT_EXPORT");
  });
  it("distinguishes an output locator from an original offset, protects raw tick precision and attributes flags", () => {
    const row = fixture("eventlog-event", {
      event_created_at: now,
      event_created_at_100ns: "2026-12-09T00:00:00.0010243Z",
      computer: "HOST-A",
      record_id: 0,
      source_sha256: "b".repeat(64),
    });
    row.fields.flags = [
      { id: "r", label: "synthetic A", grade: "A", status: "provisional", evidence: { event_id: 1102 } },
    ];
    const rec = draftRow(row, "run-A");
    expect(rec.time).toContain("0010243Z");
    expect(rec.host).toBe("HOST-A");
    expect(rec.location).toContain("레코드: 0");
    expect(rec.location).not.toContain("/artifacts");
    expect(rec.path).toBe("/source/서울/item");
    expect(rec.output).toContain("/preview/copy");
    expect(rec.output).toContain("/artifacts/1");
    expect(rec.provenance).toContain("fixture-A");
    expect(rec.review).toContain("event_id=1102");
    expect(rec.review).toContain("검증 필요");
    expect(rec.digest).toContain("a".repeat(64));
    expect(rec.digest).toContain("b".repeat(64));
    expect(rec.digest).toContain("재계산 안 함");
  });
  it("preserves timeline source row zero, copy-time exclusion, and an unresolved zone", () => {
    const t = timelineCollection.mapRow(
      {
        timestamp: now,
        record_index: 3,
        details: {
          timestamp_utc_ticks: "133700012345678901",
          source_record: { output: "events.json", row_index: 0 },
        },
      },
      0,
      { ref: { id: "timeline" } },
    );
    const out = draftRow(t, "r");
    expect(out.time).toContain("133700012345678901");
    expect(out.output).toContain("원행 번호: 0");
    expect(out.location).toBe("미확인");
    const file = filesCollection.mapRow({ path: "/fixture/A", modified_at: now }, 0, {
      ref: { id: "files" },
    });
    file.fields.modifiedOrigin = "acquisition-copy";
    expect(draftRow(file, "r").time).not.toContain(now);
    const image = fixture("media-image", { exif_datetime_original: "2026:12:09 09:00:00" });
    expect(draftRow(image, "r").time).toContain("시간대 미확인");
  });
  it("does not attribute a carve's hash to the original file; offset zero is real", () => {
    const row = analysisCollection.mapRow(
      {
        details: {
          status: "candidate",
          source_path: "/source.bin",
          offset: 0,
          length: 20,
          sha256: "c".repeat(64),
        },
      },
      12,
      { ref: { id: "analysis", kind: "carve", analysisId: "job42" } },
    );
    const rec = draftRow(row, "r");
    expect(rec.location).toContain("오프셋: 0");
    expect(rec.digest).toContain("카빙 결과");
    expect(rec.digest).not.toContain("출처 기록");
    expect(rec.output).toContain("job42");
    expect(rec.host).toBe("미확인");
  });
  it("uses visible order; refuses incomplete, ambiguous and over-limit selections", () => {
    const a = fixture("browser-visit", {}, 1);
    const b = fixture("browser-visit", {}, 2);
    const selected = new Set([a.rowKey, b.rowKey]);
    expect(draftSelection([b, a], selected).rows).toEqual([b, a]);
    expect(draftSelection([a], selected).rows).toEqual([]);
    expect(draftSelection([a, a], selected).rows).toEqual([]);
    expect(
      draftSelection([a], new Set(Array.from({ length: CSV_MAX_ROWS + 1 }, (_, i) => String(i)))).reason,
    ).toBeTruthy();
    expect(() => draftCsv([], [])).toThrow(RangeError);
  });
  it("writes the actual screen projection, including missing fields, BOM, CRLF and quoted text", () => {
    const row = fixture("kakaotalk-message", { message_text_preview: 'line1,\n"line2"' });
    const columns = draftColumns("run-a", undefined, FALLBACK_CATALOG);
    const csv = draftCsv([row], columns);
    expect(csv).toBe(
      `${CSV_BOM + columns.map((c) => csvCell(c.header)).join(",")}\r\n${columns.map((c) => csvCell(c.value(row))).join(",")}\r\n`,
    );
    expect(csv).toContain('""line2""');
  });
  it.each(["   =1+2", "\r@SUM(A1)", "\t+1", "\u0001-9", "\u200b=1"])(
    "quotes control-prefixed cells %j",
    (value) => {
      const row = makeRow(makeRef("docs", "/results/0"), { title: value });
      const cols = draftColumns("r", undefined, FALLBACK_CATALOG);
      expect(draftCsv([row], cols)).toContain(`'${value}`);
    },
  );
  it("round-trips a focused filtered draft and never changes the raw default", () => {
    const route = {
      runId: "r",
      collection: "analysis",
      kind: "carve",
      analysisId: "j",
      q: "한글",
      report: true,
    } as const;
    expect(parseHash(serializeRoute(route))).toMatchObject(route);
    expect(parseHash("#/case/r/explore/docs").report).toBeUndefined();
  });
});
