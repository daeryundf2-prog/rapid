import { expect, it } from "vitest";
import { summarizeArtifact } from "./artifactSummary";

function renderedFields(keys: readonly string[]) {
  let seed = Number(process.env.RAPIDTRIAGE_PROPERTY_SEED ?? 162);
  const messages: string[] = [];
  for (let i = 0; i < 32; i += 1) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    messages.push(`${keys[seed % keys.length]}=${seed} | completed`);
  }
  return messages;
}

function checkRendered(messages: string[]) {
  for (const message of messages) {
    const row = {
      event_message: message,
      message_rendering: { message_source: "xml-renderinginfo-message" },
    };
    expect(summarizeArtifact("eventlog-event", row, null).detail).toBe(message);
  }
}

it("PR #162: rendered field values remain distinguishable before a shared message suffix", () => {
  checkRendered(renderedFields(["decision", "result", "phase", "outcome"]));
});

it.fails("#221 (D30 #9 on PR #162): a rendered field can have the same name as a tool label", () => {
  checkRendered(["user=a | b", "user=c | b"]);
  checkRendered(renderedFields(["user", "process", "channel", "command"]));
});

const message = "user=a | b";
const preview = { message_source: "binxml-rendered-preview" };

it("retains legacy native preview formatting", () => {
  const details = { event_message: "provider=sample | channel=System | body" };
  expect(summarizeArtifact("eventlog-event", details, null).detail).toBe("body");
});

it.fails.each([
  ["event message", { event_message: message }],
  ["rendered message", { rendered_message: message, event_message: "fallback" }],
  [
    "imported field",
    { event_message: message, message_rendering: { message_source: "imported-export-field" } },
  ],
  ["preview", { event_message: message, message_rendering: preview }],
  [
    "decoded preview",
    { event_message: message, message_rendering: preview, evtx_binxml_status: "decoded", user_name: "a" },
  ],
  [
    "preview with command prefix",
    {
      event_message: `command=one | two | ${message}`,
      native_indicators: { command_line: "one | two" },
      message_rendering: preview,
    },
  ],
] as const)("#221: the %s preserves the literal pipe", (_label, details) => {
  expect(summarizeArtifact("eventlog-event", details, null).detail).toBe(message);
});

it.fails("#221: an XML message preserves literal provider and channel fields", () => {
  const details = {
    event_message: "provider=A | channel=B | detail",
    parser: "windows-eventlog-xml",
    source_format: "xml",
  };
  expect(summarizeArtifact("eventlog-event", details, null).detail).toBe("provider=A | channel=B | detail");
});
