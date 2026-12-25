import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { MobileMessagePanel } from "./MobileMessagePanel";

afterEach(cleanup);

describe("MobileMessagePanel", () => {
  it("shows source text, roles and a wall clock without guessing the sender or the zone", () => {
    render(
      <MobileMessagePanel
        partial={false}
        fields={{
          message_text: "첫 줄\n둘째 줄",
          sender: "",
          recipient: "실제 수신자",
          participants: ["참여자일 뿐"],
          message_role_basis: "explicit-export-fields",
          timestamp: "2025-02-01T12:00:00",
          timestamp_raw: "20250201120000",
          timestamp_timezone: "local-unknown",
          source_path: "D:/synthetic/messages.csv",
          source_index: 0,
        }}
      />,
    );
    const panel = screen.getByRole("region", { name: "모바일 메시지 내용" });
    expect(panel.textContent).toContain("첫 줄\n둘째 줄");
    expect(panel.textContent).toContain("발신 필드미기록");
    expect(panel.textContent).toContain("수신 필드실제 수신자");
    expect(panel.textContent).not.toContain("참여자일 뿐");
    expect(panel.textContent).toContain("20250201120000");
    expect(panel.textContent).toContain("시간대 미확정");
    expect(panel.textContent).toContain("인덱스 (0부터)0");
  });

  it("shows the earlier texts of an edited message read from the phone's database", () => {
    render(
      <MobileMessagePanel
        partial={false}
        fields={{
          message_text: "고친 글",
          message_role_basis: "source-database-columns",
          sender: "+821011112222",
          source_path: "/case/sms.db",
          source_table: "message",
          source_row_id: 41,
          previous_versions: [{ version: 1, written_at: "2024-01-15T19:30:07+00:00", text: "처음 글" }],
        }}
      />,
    );
    const panel = screen.getByRole("region", { name: "모바일 메시지 내용" });
    expect(panel.textContent).toContain("편집 전 본문1번째 판 · 2024-01-15T19:30:07+00:00처음 글");
    expect(panel.textContent).toContain("message · 41");
    expect(panel.textContent).not.toContain("내보내기");
  });

  it("labels a partial body and refuses to assert legacy sender provenance", () => {
    render(
      <MobileMessagePanel partial fields={{ message_text_preview: "일부 텍스트", sender: "참여자 후보" }} />,
    );
    expect(screen.getByText(/본문 일부만 확인/)).toBeTruthy();
    expect(screen.getByText(/발신·수신 값의 근거가 표시되지 않습니다/)).toBeTruthy();
  });
});
