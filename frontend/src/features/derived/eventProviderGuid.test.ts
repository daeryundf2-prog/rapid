import { expect, it } from "vitest";
import { eventSummaryKo } from "./derivedFields";

it.each([
  ["Microsoft-Windows-PowerShell", "4104", "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}"],
  ["PowerShellCore", "4104", "f90714a8-5509-434a-bf6d-b1624c8a19a2"],
  ["Microsoft-Windows-Security-Auditing", "4624", "54849625-5478-4994-a5ba-3e3b0328c30d"],
  ["Microsoft-Windows-Eventlog", "1102", "fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148"],
  ["Microsoft-Windows-TerminalServices-LocalSessionManager", "41", "5d896912-022d-40aa-a3a8-4fa5515c76d7"],
  [
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
    "1149",
    "c76baa63-ae81-421c-b425-340b4b24157f",
  ],
  ["Microsoft-Windows-Windows Defender", "1116", "11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78"],
  ["Microsoft-Windows-Kernel-Power", "41", "331c3b3a-2005-44c2-ac5e-77220c37d6b4"],
  ["Microsoft-Windows-Kernel-General", "12", "a68ca8b7-004f-d7b6-a698-07e2de0f1f5d"],
  ["Microsoft-Windows-UserPnp", "20001", "96f4a050-7e31-453c-88be-9634f4e02139"],
  ["Application Error", "1000", "a0e9b465-b939-57d7-b27d-95d8e925ff57"],
  ["Windows Error Reporting", "1001", "0ead09bd-2157-539a-8d6d-c87f95b64d70"],
])("%s chooses the same summary with only its GUID", (provider, id, guid) => {
  const row = { event_id: id, event_description: "Fixture" };
  const named = eventSummaryKo({ ...row, provider_name: provider });
  expect(named).not.toBe(`Fixture (ID ${id})`);
  expect(eventSummaryKo({ ...row, provider_guid: guid })).toBe(named);
});

it("keeps an unrelated provider generic even on a matching channel", () => {
  const row = {
    event_id: "4104",
    channel: "Microsoft-Windows-PowerShell/Operational",
    event_description: "Fixture",
  };
  expect(eventSummaryKo({ ...row, ProviderGuid: "{00000000-0000-0000-0000-000000000001}" })).toBe(
    "Fixture (ID 4104)",
  );
  expect(
    eventSummaryKo({
      ...row,
      ProviderGuid: "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}",
      ProviderName: "Fixture",
    }),
  ).toBe("Fixture (ID 4104)");
});
