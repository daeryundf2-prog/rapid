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
  let seed = Number(process.env.RAPIDTRIAGE_PROPERTY_SEED ?? 154);
  function next() {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  }
  function spelling(value: string) {
    return [...value].map((c) => (next() & 0x80000000 ? c.toUpperCase() : c.toLowerCase())).join("");
  }

  const decoded = {
    source_format: "evtx",
    evtx_binxml_status: "decoded",
    evtx_channel_hint_source: "binxml-system",
  };
  // Independently enumerate the documented provider/channel identities and both wire types.
  const identities = [
    ["PowerShellCore", "PowerShellCore/Operational", [4104]],
    ["Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational", [4104]],
    ["Microsoft-Windows-Security-Auditing", "Security", [4624, 4625, 4672, 4688, 4697, 4698]],
    ["Microsoft-Windows-Eventlog", "Security", [1102]],
    ["Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", [1, 3]],
  ] as const;

  for (let i = 0; i < 48; i += 1) {
    for (const [provider, channel, ids] of identities) {
      const id = ids[i % ids.length];
      for (const event_id of [id, String(id)]) {
        const identity = { event_id, provider_name: spelling(provider), channel: spelling(channel) };
        const valid = catalogue.eventMeaning({ ...decoded, ...identity });
        expect(valid?.meaning).toBeTruthy();
        for (const changed of [
          { ...identity, provider_name: `fixture-${next()}` },
          { ...identity, channel: `fixture-${next()}/Operational` },
          { ...identity, event_id: 60000 + (next() % 1024) },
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
    }
  }
});
