import { expect, it } from "vitest";
import { summarizeArtifact } from "./artifactSummary";

function renderedFields(keys: readonly string[]) {
  let seed = 162;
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

it("D30 #9 residual on PR #162: a rendered field can have the same name as a tool label", () => {
  checkRendered(["user=a | b", "user=c | b"]);
  checkRendered(renderedFields(["user", "process", "channel", "command"]));
});

it("keeps literal pipes in rendered fields and retains native preview formatting", () => {
  const message = "user=a | b";
  const summary = (details: Record<string, unknown>) =>
    summarizeArtifact("eventlog-event", details, null).detail;
  expect(summary({ event_message: message })).toBe(message);
  expect(summary({ rendered_message: message, event_message: "fallback" })).toBe(message);
  expect(
    summary({ event_message: message, message_rendering: { message_source: "imported-export-field" } }),
  ).toBe(message);
  expect(summary({ event_message: "provider=sample | channel=System | body" })).toBe("body");
  const preview = { message_source: "binxml-rendered-preview" };
  expect(summary({ event_message: message, message_rendering: preview })).toBe(message);
  expect(
    summary({
      event_message: message,
      message_rendering: preview,
      evtx_binxml_status: "decoded",
      user_name: "a",
    }),
  ).toBe(message);
  expect(
    summary({
      event_message: `command=one | two | ${message}`,
      native_indicators: { command_line: "one | two" },
      message_rendering: preview,
    }),
  ).toBe(message);
  expect(
    summary({
      event_message: "provider=A | channel=B | detail",
      parser: "windows-eventlog-xml",
      source_format: "xml",
    }),
  ).toBe("provider=A | channel=B | detail");
});
