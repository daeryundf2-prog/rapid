// WHY: the status bar's "지금 어디" line showed the raw collection id for installed-programs/user-activity (N20 evidence).
import { describe, expect, it } from "vitest";
import { whereText } from "./ContextHint";

describe("whereText (status bar 지금 어디)", () => {
  it("shows the Korean label for installed-programs and user-activity, not the raw collection id", () => {
    expect(whereText("installed-programs")).toBe("탐색 › 설치 프로그램");
    expect(whereText("user-activity")).toBe("탐색 › 사용자 행위");
  });

  it("is empty with no collection", () => {
    expect(whereText(null)).toBe("");
  });
});
