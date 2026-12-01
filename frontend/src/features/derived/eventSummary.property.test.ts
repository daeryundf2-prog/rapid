import { expect, it } from "vitest";
import * as modes from "../viewer/modes";
import { eventSummaryKo } from "./derivedFields";

// PR #162 introduces isRecordTarget alongside its provider-aware summary changes.
const afterProviderFix = "isRecordTarget" in modes ? it : it.fails;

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

afterProviderFix("PR #162: an unrelated System provider keeps its own event description", () => {
  serviceEvents((event, id) => {
    expect(eventSummaryKo(event)).toBe(`Fixture event (ID ${id})`);
  });
});

it.fails("D30 #8 residual on PR #162: an extended provider name belongs to a different manifest", () => {
  serviceEvents((event, id) => {
    const provider_name = `Service Control Manager-${event.provider_name}`;
    expect(eventSummaryKo({ ...event, provider_name })).toBe(`Fixture event (ID ${id})`);
  });
});
