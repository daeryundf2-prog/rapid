import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { groupAiSessions, isWrapperPrompt, promptTitle } from "./aiChat";
import { effectiveView, viewDisabledReason } from "./availability";

let seq = 0;
function agentRow(type: string, details: Record<string, unknown>): GridRow {
  seq += 1;
  return {
    rowKey: `artifacts:claude-code:/artifacts/${seq}`,
    ref: { collection: "artifacts", kind: "claude-code", locator: `/artifacts/${seq}` },
    title: "",
    sourcePath: "Users/a/.claude/projects/p/s.jsonl",
    timestamp: null,
    artifactType: type,
    provider: "claude-code",
    sha256: null,
    reviewStatus: null,
    tags: [],
    fields: { details: { session_id: "s1", ...details } },
  };
}

const msg = (role: string, at: string, text: string, line: number) =>
  agentRow("agent-message", { role, text, timestamp_utc: at, source_line: line });

describe("AI 대화: prompt → result turns", () => {
  it("pairs each typed prompt with the replies and tool use that follow it, in recorded order", () => {
    const rows = [
      // Listing order is not recorded order: the model sorts by time, then transcript line.
      msg("assistant", "2026-11-27T05:01:25Z", "도와드릴 수 없습니다", 2),
      msg("user", "2026-11-27T05:01:10Z", "매크로 만들어줘", 1),
      msg("user", "2026-11-28T09:12:44Z", "완전히 지우는 명령어", 5),
      agentRow("agent-tool-call", {
        role: "assistant",
        tool_name: "Bash",
        command_line: "cipher /w:E:\\",
        timestamp_utc: "2026-11-28T09:13:30Z",
        source_line: 7,
      }),
      agentRow("agent-tool-result", {
        role: "tool",
        text: "Writing 0x00",
        timestamp_utc: "2026-11-28T09:14:30Z",
        source_line: 8,
      }),
      msg("assistant", "2026-11-28T09:13:05Z", "cipher /w 를 쓰세요", 6),
    ];
    const [session] = groupAiSessions(rows);
    expect(session?.turns.map((t) => t.promptText)).toEqual(["매크로 만들어줘", "완전히 지우는 명령어"]);
    expect(session?.turns[0]?.steps.map((s) => s.text)).toEqual(["도와드릴 수 없습니다"]);
    expect(session?.turns[1]?.steps.map((s) => [s.kind, s.text])).toEqual([
      ["reply", "cipher /w 를 쓰세요"],
      ["tool-call", "cipher /w:E:\\"],
      ["tool-result", "Writing 0x00"],
    ]);
  });

  it("keeps agent output recorded before any prompt as a prompt-less turn, and sessions apart", () => {
    const early = msg("assistant", "2026-11-27T05:00:00Z", "세션 시작 요약", 1);
    const other = agentRow("agent-message", {
      session_id: "s2",
      role: "user",
      text: "다른 세션",
      timestamp_utc: "2026-11-29T01:00:00Z",
    });
    const sessions = groupAiSessions([early, msg("user", "2026-11-27T05:01:00Z", "질문", 2), other]);
    expect(sessions.map((s) => s.id)).toEqual(["s2", "s1"]);
    const s1 = sessions[1];
    expect(s1?.turns[0]?.prompt).toBeNull();
    expect(s1?.turns[0]?.steps[0]?.text).toBe("세션 시작 요약");
    expect(s1?.turns[1]?.promptText).toBe("질문");
  });

  it("does not treat a relayed agent turn as a typed prompt", () => {
    const relayed = agentRow("agent-message", {
      role: "user",
      attribution: "agent",
      text: "subagent task",
      timestamp_utc: "2026-11-27T05:00:01Z",
    });
    const [session] = groupAiSessions([msg("user", "2026-11-27T05:00:00Z", "진짜 질문", 1), relayed]);
    expect(session?.turns).toHaveLength(1);
    expect(session?.turns[0]?.steps[0]?.text).toBe("subagent task");
  });

  it("titles a session by what the person typed, not by the harness wrapping around it", () => {
    const wrapped =
      "<conversation_history>\nUSER: 이전 대화\n</conversation_history>\n" +
      "The above is the conversation history so far, provided as context.\n" +
      "<system-reminder>\nctx\n</system-reminder>\nRAPID 프론트엔드 검토해봐";
    expect(promptTitle(wrapped)).toBe("RAPID 프론트엔드 검토해봐");
    expect(isWrapperPrompt(wrapped)).toBe(false);
    expect(isWrapperPrompt("<system-reminder>\nonly context\n</system-reminder>")).toBe(true);
    // Markup the person typed is evidence: it is never stripped as if a harness wrote it.
    expect(promptTitle("<div class=x>숨긴 매크로</div> 고쳐줘")).toBe(
      "<div class=x>숨긴 매크로</div> 고쳐줘",
    );
    expect(isWrapperPrompt("<b>bold</b>")).toBe(false);
    const [session] = groupAiSessions([
      msg("user", "2026-11-27T05:00:00Z", "Tool result (Bash, id=toolu_1):\nok", 1),
      msg("user", "2026-11-27T05:00:01Z", wrapped, 2),
    ]);
    // A user-role record that relays tool output is a result, never a prompt or the title.
    expect(session?.title).toBe("RAPID 프론트엔드 검토해봐");
    expect(session?.turns[0]?.prompt).toBeNull();
    expect(session?.turns[0]?.steps[0]?.kind).toBe("tool-result");
    expect(session?.automated).toBe(false);
  });

  it("opens AI agent nodes on the conversation view, other nodes on columns", () => {
    expect(viewDisabledReason("chat", { id: "artifacts", kind: "codex-cli" })).toBeUndefined();
    expect(effectiveView(undefined, { id: "artifacts", kind: "claude-code" })).toBe("chat");
    expect(effectiveView("columns", { id: "artifacts", kind: "claude-code" })).toBe("columns");
    expect(effectiveView(undefined, { id: "artifacts", kind: "browser" })).toBe("columns");
  });
});
