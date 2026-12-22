/** WHY: covers the artifact-activity grid columns (시각·사용자·행위·대상·앱·직접·근거·참고 시각). */
import { describe, expect, it } from "vitest";
import {
  directInferredChipText,
  USER_ACTIVITY_COLUMNS,
  type UserActivityRow,
  userCellTooltip,
} from "./userActivityColumns";

const DIRECT_ROW: UserActivityRow = {
  time: "2024-01-01T09:00:00Z",
  user: "alice",
  user_sid: null,
  action: "logon",
  action_label: "로그온",
  target: "2",
  app: "winlogon",
  direct: true,
  basis: "target_user_name",
};

const INFERRED_SID_ROW: UserActivityRow = {
  time: "2024-01-01T10:00:00Z",
  user: "S-1-5-21-9-9-9-9999",
  user_sid: "S-1-5-21-9-9-9-9999",
  action: "web-visit",
  action_label: "웹 방문",
  target: "https://example.com",
  app: "Chrome",
  direct: false,
  basis: "휴리스틱 추정(경로 패턴)",
};

describe("사용자 행위 column set", () => {
  it("declares the columns in order", () => {
    expect(USER_ACTIVITY_COLUMNS.map((col) => col.id)).toEqual([
      "time",
      "user",
      "action",
      "target",
      "app",
      "direct",
      "basis",
      "other_time",
    ]);
    expect(USER_ACTIVITY_COLUMNS.map((col) => col.header)).toEqual([
      "시각",
      "사용자",
      "행위",
      "대상",
      "앱",
      "직접/추정",
      "근거",
      "참고 시각",
    ]);
  });

  it("행위 column shows the Korean action label, not the id", () => {
    const column = USER_ACTIVITY_COLUMNS.find((col) => col.id === "action")!;
    expect(column.text(DIRECT_ROW, "UTC")).toBe("로그온");
  });

  it("직접/추정 column renders 직접 or 추정 from the row's direct flag", () => {
    const column = USER_ACTIVITY_COLUMNS.find((col) => col.id === "direct")!;
    expect(column.text(DIRECT_ROW, "UTC")).toBe("직접");
    expect(column.text(INFERRED_SID_ROW, "UTC")).toBe("추정");
    expect(column.text({ ...INFERRED_SID_ROW, user: "", user_sid: null }, "UTC")).toBe("미상");
  });

  it("근거 column shows the attribution basis text", () => {
    const column = USER_ACTIVITY_COLUMNS.find((col) => col.id === "basis")!;
    expect(column.text(DIRECT_ROW, "UTC")).toBe("target_user_name");
    expect(column.text(INFERRED_SID_ROW, "UTC")).toContain("추정");
  });

  it("시각 column formats the ISO time in the given timezone", () => {
    const column = USER_ACTIVITY_COLUMNS.find((col) => col.id === "time")!;
    expect(column.text(DIRECT_ROW, "UTC")).toBeTruthy();
    expect(column.text({ ...DIRECT_ROW, time: "" }, "UTC")).toBe("");
  });

  it("참고 시각 column names whose time it shows and stays apart from 시각", () => {
    const row = {
      ...DIRECT_ROW,
      time: "",
      other_time: "2020-01-01T00:00:00Z",
      other_time_label: "대상 파일 수정 시각",
    };
    const other = USER_ACTIVITY_COLUMNS.find((col) => col.id === "other_time")!;
    const time = USER_ACTIVITY_COLUMNS.find((col) => col.id === "time")!;
    expect(other.text(row, "UTC")).toMatch(/^대상 파일 수정 시각 2020-01-01 00:00:00/);
    expect(time.text(row, "UTC")).toBe("");
    expect(other.text(DIRECT_ROW, "UTC")).toBe("");
  });

  it("사용자 cell tooltip shows the raw SID when the row's name did not resolve", () => {
    expect(userCellTooltip(INFERRED_SID_ROW)).toContain("S-1-5-21-9-9-9-9999");
    expect(userCellTooltip(DIRECT_ROW)).toBe("alice");
  });
});

describe("직접/추정 chip text", () => {
  it("formats as '직접 n / 추정 n'", () => {
    expect(directInferredChipText(3, 1)).toBe("직접 3 / 추정 1");
    expect(directInferredChipText(0, 0)).toBe("직접 0 / 추정 0");
    expect(directInferredChipText(3, 1, 2)).toBe("직접 3 / 추정 1 / 미상 2");
  });
});
