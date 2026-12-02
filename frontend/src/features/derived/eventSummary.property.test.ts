import { expect, it } from "vitest";
import { eventSummaryKo } from "./derivedFields";

function serviceEvents(assertSummary: (event: Record<string, unknown>, id: string) => void) {
  let seed = 162;
  for (let index = 0; index < 32; index += 1) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    const id = ["7045", "7034", "7036"][seed % 3] ?? "7045";
    assertSummary(
      {
        event_id: id,
        channel: "System",
        event_description: "Fixture event",
        provider_name: `fixture-${seed}`,
        service_name: `sample-${seed}`,
      },
      id,
    );
  }
}

it("uses the service provider's own fields for its service events", () => {
  serviceEvents((event) => {
    expect(eventSummaryKo({ ...event, provider_name: "Service Control Manager" })).toContain(
      event.service_name,
    );
  });
});

it("PR #162: an unrelated System provider keeps its own event description", () => {
  serviceEvents((event, id) => {
    expect(eventSummaryKo(event)).toBe(`Fixture event (ID ${id})`);
  });
});

it("D30 #8 residual on PR #162: an extended provider name belongs to a different manifest", () => {
  serviceEvents((event, id) => {
    const provider_name = `Service Control Manager-${event.provider_name}`;
    expect(eventSummaryKo({ ...event, provider_name })).toBe(`Fixture event (ID ${id})`);
  });
});

it("resolves 7045 by exact provider identity, including a GUID-only record", () => {
  const row = { event_id: "7045", channel: "System", event_description: "Fixture", service_name: "sample" };
  const guid = "{555908D1-A6D7-4695-8E1E-26931D2012F4}";
  expect(eventSummaryKo({ ...row, provider_name: "Service Control Manager-x" })).toBe("Fixture (ID 7045)");
  expect(eventSummaryKo({ ...row, provider_name: "SERVICE CONTROL MANAGER" })).toContain("sample");
  expect(eventSummaryKo({ ...row, provider_guid: guid })).toContain("sample");
  const otherGuid = guid.replace("5559", "5558");
  expect(eventSummaryKo({ ...row, provider_guid: otherGuid })).toBe("Fixture (ID 7045)");
  // A recorded provider name takes precedence. Use its GUID to resolve an unnamed record.
  expect(eventSummaryKo({ ...row, provider_name: "Service Control Manager-x", provider_guid: guid })).toBe(
    "Fixture (ID 7045)",
  );
  expect(
    eventSummaryKo({ ...row, provider_name: "Service Control Manager", provider_guid: otherGuid }),
  ).toContain("sample");
  expect(eventSummaryKo({ ...row, provider_name: [], ProviderName: "Service Control Manager" })).toContain(
    "sample",
  );
  expect(eventSummaryKo({ ...row, data: { ProviderName: "Service Control Manager" } })).toBe(
    "Fixture (ID 7045)",
  );
});

it("preserves the driver-install summary for a channel-only record", () => {
  expect(
    eventSummaryKo({
      event_id: "20001",
      channel: "Microsoft-Windows-UserPnp/DeviceInstall",
      device_instance_id: "fixture",
    }),
  ).toContain("fixture");
});
