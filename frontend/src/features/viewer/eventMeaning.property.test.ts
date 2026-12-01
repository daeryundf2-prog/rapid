import { expect, it } from "vitest";

type Identity = Record<string, unknown>;
interface MeaningModule {
  eventMeaning(fields: Identity): { meaning: string } | undefined;
}

// Vite resolves this test on branches both before and after PR #154 adds the viewer catalogue.
const modules = import.meta.glob<MeaningModule>("./eventMeaning.ts", { eager: true });
const catalogue = modules["./eventMeaning.ts"];

it.skipIf(!catalogue)("PR #154 scopes the meaning of a decoded EVTX ID to its provider and channel", () => {
  if (!catalogue) throw new Error("eventMeaning module missing");
  let seed = 154;
  function next() {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  }
  function spelling(value: string) {
    return [...value].map((c) => (next() & 0x80000000 ? c.toUpperCase() : c.toLowerCase())).join("");
  }

  for (let i = 0; i < 48; i += 1) {
    const identity = {
      event_id: next() & 1 ? 4104 : "4104",
      provider_name: spelling("PowerShellCore"),
      channel: spelling("PowerShellCore/Operational"),
    };
    const decoded = {
      source_format: "evtx",
      evtx_binxml_status: "decoded",
      evtx_channel_hint_source: "binxml-system",
    };
    const valid = catalogue.eventMeaning({ ...decoded, ...identity });
    expect(valid?.meaning).toBeTruthy();
    for (const changed of [
      { ...identity, provider_name: `fixture-${next()}` },
      { ...identity, channel: `fixture-${next()}/Operational` },
      { ...identity, event_id: next() % 1024 },
    ]) {
      // A full-detail record's System section takes precedence over conflicting top-level copies.
      expect(
        catalogue.eventMeaning({ ...decoded, ...identity, binxml_system_fields: changed }),
      ).toBeUndefined();
      expect(catalogue.eventMeaning({ ...decoded, ...changed, binxml_system_fields: identity })).toEqual(
        valid,
      );
      expect(catalogue.eventMeaning({ ...decoded, ...changed })).toBeUndefined();
    }
    expect(catalogue.eventMeaning({ source_format: "evtx", ...identity })).toBeUndefined();
  }
});
