import { describe, expect, it } from "vitest";
import { eventHeaderTime, eventTimestampMeaning } from "./eventMeaning";

const HEADER = "EVTX 레코드 헤더의 시각입니다. System/TimeCreated 본문에서 확인한 값은 아닙니다.";
const PRECISE = "2025-05-27T01:51:29.0000000Z";

// WHY: provenance fixture copies backend triage and detection rows for an EVTX record without System/TimeCreated.
const shared = {
  source_format: "evtx",
  timestamp: "2025-05-27T01:51:29+00:00",
  timestamp_source: "record-header",
  timestamp_status: "ok",
  timestamp_filetime: 133927842890000000,
  record_header_filetime: 133927842890000000,
  timestamp_100ns: PRECISE,
  evtx_binxml_status: "decoded",
  evtx_channel_hint_source: "binxml-system",
};

describe("EVTX record-header time provenance", () => {
  it.each([
    ["triage event row", { ...shared, parser: "windows-eventlog-evtx-native" }],
    ["detection row", { ...shared, parser: "windows-eventlog-builtin-rulepack" }],
  ])("%s explains the header time", (_name, row) => {
    expect(eventHeaderTime(row)).toBe(PRECISE);
    expect(eventTimestampMeaning(row)).toBe(HEADER);
  });
});
