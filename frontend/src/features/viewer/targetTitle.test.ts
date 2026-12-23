import { describe, expect, it } from "vitest";
import type { SourcePreview } from "../../api/viewer";
import type { ViewerTarget } from "../../contracts/viewer";
import { targetTitle } from "./targetTitle";

const path = "D:/a.pst::받은 편지함/0x8064";
const target = (more: Partial<ViewerTarget> = {}): ViewerTarget => ({
  runId: "r1",
  ref: { collection: "artifacts", kind: "email", locator: "/artifacts/5" },
  sourcePath: path,
  ...more,
});
const preview = (subjects: string[], name = "0x8064.eml") =>
  ({
    name,
    path,
    preview_type: "email",
    email: { messages: subjects.map((subject, i) => ({ index: i + 1, subject })) },
  }) as unknown as SourcePreview;
const row = (artifactType: string, title: string) => ({
  artifactType,
  title,
  ref: { locator: "/artifacts/5" },
});

describe("메일의 뷰어 제목", () => {
  it("is the subject, never the node id", () => {
    expect(targetTitle(target(), preview(["견적 송부"]))).toBe("견적 송부");
    expect(targetTitle(target(), preview([""]))).toBe("제목 없는 메일");
    expect(targetTitle(target(), null, row("email-message", "견적 송부"))).toBe("견적 송부");
  });

  it("is the mail of a search hit, also for a hit in its attachment and when the file cannot be opened", () => {
    const hit = { ...row("pst", "계약.docx"), fields: { namedMail: true, parentMail: "견적 송부" } };
    expect(targetTitle(target(), null, hit)).toBe("견적 송부");
    expect(targetTitle(target(), null, { ...hit, title: "견적 송부", fields: { namedMail: true } })).toBe(
      "견적 송부",
    );
  });

  it("is the selected mail of a mailbox, and the file name for the mailbox itself", () => {
    const mbox = preview(["첫 메일", "둘째 메일"], "inbox.mbox");
    expect(targetTitle(target({ highlight: { message: { index: 2, subject: "둘째 메일" } } }), mbox)).toBe(
      "둘째 메일",
    );
    expect(targetTitle(target(), mbox)).toBe("inbox.mbox");
  });

  it("is the name of an Outlook contact, which has no subject", () => {
    expect(targetTitle(target(), preview([""]), row("contact", "이영희"))).toBe("이영희");
  });
});
