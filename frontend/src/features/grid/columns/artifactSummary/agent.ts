import { str } from "../common";
import { type ArtifactSummary, clip, type Details, firstStr } from "./values";

/** Korean reading of a coding-agent turn's `role` (the roles the agent parsers write). */
export const AGENT_ROLE_KO: Readonly<Record<string, string>> = {
  user: "사용자",
  human: "사용자",
  assistant: "에이전트",
  model: "에이전트",
  developer: "개발자 지시",
  system: "시스템",
  tool: "도구",
  toolresult: "도구 결과",
};

/**
 * Coding-agent transcript row (agent-message · agent-tool-call · agent-tool-result · agent-parse-note
 * …): the examiner asks which prompt produced which answer, so the title is the turn's own text —
 * never the JSONL file name — and the detail says who wrote it, with which model and tool.
 */
export function agentSummary(details: Details, name: string): ArtifactSummary {
  const text = firstStr(details, ["text"]);
  const toolName = str(details.tool_name);
  const command = firstStr(details, ["command_line"]);
  const role = str(details.role);
  const called = toolName ? [toolName, command].filter(Boolean).join(" ") : command;
  const title =
    text ?? called ?? firstStr(details, ["summary", "title", "name", "reason", "event_type"]) ?? name;
  return {
    title: clip(title),
    // The tool name is already in the title when the row has no text of its own.
    detail: [AGENT_ROLE_KO[role.toLowerCase()] ?? role, str(details.model), text ? toolName : ""]
      .filter(Boolean)
      .join(" · "),
  };
}
