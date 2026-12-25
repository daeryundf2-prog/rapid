/** WHY: evidence identity: Who and what an event is about, apart from who logged it; an account name only for its own SID. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { eventRecordXml } from "./recordXml";
import { resolveSid, samNames } from "./sidNames";

describe("원본 레코드(재구성) System fields", () => {
  const created = {
    event_id: "4688",
    process_id: "5120",
    process_id_source: "event-data",
    record_process_id: "4",
    user_sid: "S-1-5-21-1-2-3-1001",
    event_data: { NewProcessId: "0x1400", SubjectUserSid: "S-1-5-21-1-2-3-1001" },
  };
  it("Execution names the process that logged the event, not the created one", () => {
    expect(eventRecordXml(created)).toContain('<Execution ProcessID="4" />');
  });
  it("Security names the logging account; one read from EventData is not written there", () => {
    expect(eventRecordXml(created)).not.toContain("<Security");
    expect(eventRecordXml({ ...created, record_user_sid: "S-1-5-18" })).toContain(
      '<Security UserID="S-1-5-18" />',
    );
  });
  it("keeps the header's own values when the event names none", () => {
    const xml = eventRecordXml({
      event_id: "7036",
      process_id: "700",
      process_id_source: "record-header",
      user_sid: "S-1-5-18",
    });
    expect(xml).toContain('<Execution ProcessID="700" />');
    expect(xml).toContain('<Security UserID="S-1-5-18" />');
  });
});

describe("SID → account name from the run's SAM rows", () => {
  afterEach(() => vi.unstubAllGlobals());
  const serve = (accounts: Array<Record<string, string>>) =>
    installFetch({
      "/artifacts": () =>
        jsonResponse({
          artifacts: {
            "windows-os-account": {
              artifacts: accounts.map((details, record_index) => ({
                record_index,
                artifact_type: "windows-sam-account",
                details,
              })),
              pagination: { matched: accounts.length },
            },
          },
        }),
    });

  it("does not give another domain's account the name of a local one with the same RID", async () => {
    serve([{ user_name: "alice", sid: "S-1-5-21-1-2-3-1001", rid: "1001" }]);
    const sam = await samNames("run-sid");
    expect(resolveSid("S-1-5-21-1-2-3-1001", sam)).toEqual({ name: "alice", source: "sam" });
    expect(resolveSid("S-1-5-21-7-8-9-1001", sam)).toBeNull();
  });
  it("a RID-only account is named as a RID match, and never when two accounts share the RID", async () => {
    serve([
      { user_name: "bob", rid: "1002" },
      { user_name: "carol", rid: "1003" },
      { user_name: "dave", rid: "1003" },
    ]);
    const sam = await samNames("run-rid");
    expect(resolveSid("S-1-5-21-7-8-9-1002", sam)).toEqual({ name: "bob", source: "sam-rid" });
    expect(resolveSid("S-1-5-21-7-8-9-1003", sam)).toBeNull();
  });
});
