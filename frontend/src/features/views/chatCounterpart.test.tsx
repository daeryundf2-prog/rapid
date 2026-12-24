/** Android SMS exports name only the other party (`address`): each person is a conversation of their own. */
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { makeRow } from "../grid/columns/common";
import { MobileMessagePanel } from "../viewer/views/MobileMessagePanel";
import { groupConversations } from "./chat";

afterEach(cleanup);

const sms = (index: number, counterpart: string, direction: string, text: string) => ({
  ...makeRow(
    { collection: "artifacts", kind: "mobile-export", locator: `/artifacts/${index}` },
    { title: text, sourcePath: "C:/export/sms.json" },
    {
      details: {
        sender: "",
        recipient: "",
        participants: [],
        conversation_id: "",
        counterpart,
        direction,
        message_text: text,
        timestamp: `2026-01-01T00:00:0${index}Z`,
      },
    },
  ),
  artifactType: "mobile-message",
});

it("does not merge different people into one conversation named after the export file", () => {
  const conversations = groupConversations([
    sms(1, "+8210111", "incoming", "a"),
    sms(2, "+8210222", "outgoing", "b"),
    sms(3, "+8210111", "", "c"),
  ]);
  expect(conversations.map((c) => [c.label, c.participants, c.messages.length])).toEqual([
    ["+8210111", ["+8210111"], 2],
    ["+8210222", ["+8210222"], 1],
  ]);
  const [first, unknown] = conversations[0]?.messages ?? [];
  expect(first?.sender).toBe("+8210111");
  expect(unknown?.sender).toBe("");
  expect(conversations[1]?.messages[0]).toMatchObject({ recipient: "+8210222", sender: "", outgoing: true });
});

it("the viewer names the other party of such a message", () => {
  render(
    <MobileMessagePanel
      partial={false}
      fields={{ message_text: "a", counterpart: "+8210111", message_role_basis: "explicit-export-fields" }}
    />,
  );
  expect(screen.getByText("+8210111")).toBeTruthy();
});
