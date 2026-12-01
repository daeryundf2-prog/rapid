import { expect, it } from "vitest";
import * as modes from "../../viewer/modes";
import { summarizeArtifact } from "./artifactSummary";

// PR #162 adds isRecordTarget and the first fix for dropping a rendered key=value prefix.
const afterMessageFix = "isRecordTarget" in modes ? it : it.fails;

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

afterMessageFix(
  "PR #162: rendered field values remain distinguishable before a shared message suffix",
  () => {
    checkRendered(renderedFields(["decision", "result", "phase", "outcome"]));
  },
);

it.fails("D30 #9 residual on PR #162: a rendered field can have the same name as a tool label", () => {
  checkRendered(renderedFields(["user", "process", "channel", "command"]));
});
