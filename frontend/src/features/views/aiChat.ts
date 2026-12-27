/**
 * AI 대화 model: AI agent records (claude-code, codex-cli, gemini-cli, omp-pi, editor-chat rows of
 * artifacts/ai_agent_*.py: `agent-message` · `agent-tool-call` · `agent-tool-result`) → sessions of
 * turns. A turn is one prompt the user typed and everything the agent did in answer to it (replies,
 * tool calls and their results) until the next prompt, so a reviewer reads prompt → result as a pair.
 */

import type { GridRow } from "../../contracts/collection";

export type AiStepKind = "reply" | "tool-call" | "tool-result" | "note";

export interface AiStep {
  row: GridRow;
  kind: AiStepKind;
  text: string;
  toolName: string;
  model: string;
  timestamp: string | null;
}

export interface AiTurn {
  /** The typed prompt; null for agent output recorded before the session's first prompt. */
  prompt: GridRow | null;
  promptText: string;
  /** The prompt is a harness wrapper (sub-agent / automation input), not text a person typed. */
  automated: boolean;
  timestamp: string | null;
  steps: AiStep[];
}

export interface AiSession {
  id: string;
  /** What the session was about: its first typed prompt, else the task line of a wrapper prompt. */
  title: string;
  /** Every prompt is a harness wrapper: the session ran without a person typing. */
  automated: boolean;
  agent: string;
  cwd: string;
  models: string[];
  turns: AiTurn[];
  firstTimestamp: string | null;
  lastTimestamp: string | null;
}

type Rec = Record<string, unknown>;

const isRec = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);

function text(v: unknown): string {
  if (typeof v === "string") return v.trim();
  if (typeof v === "number") return String(v);
  return "";
}

function details(row: GridRow): Rec {
  return isRec(row.fields.details) ? row.fields.details : {};
}

export function isAgentRow(row: GridRow): boolean {
  return (row.artifactType ?? "").startsWith("agent-");
}

function rowTime(row: GridRow): string | null {
  const d = details(row);
  return text(d.timestamp_utc) || row.timestamp || null;
}

function timeValue(value: string | null): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

/** A prompt the user typed: a user message with text (a relayed agent turn is attributed `agent`). */
function isPrompt(row: GridRow): boolean {
  const d = details(row);
  return (
    row.artifactType === "agent-message" &&
    text(d.role) === "user" &&
    text(d.attribution) !== "agent" &&
    Boolean(text(d.text)) &&
    !isRelayedToolResult(text(d.text))
  );
}

function stepOf(row: GridRow): AiStep {
  const d = details(row);
  const type = row.artifactType ?? "";
  const kind: AiStepKind =
    type === "agent-tool-call"
      ? "tool-call"
      : type === "agent-tool-result"
        ? "tool-result"
        : type === "agent-message"
          ? text(d.role) === "user" && isRelayedToolResult(text(d.text))
            ? "tool-result"
            : "reply"
          : "note";
  return {
    row,
    kind,
    text: text(d.text) || text(d.command_line) || text(d.patch) || "",
    toolName: text(d.tool_name),
    model: text(d.model),
    timestamp: rowTime(row),
  };
}

/**
 * Text a harness adds around (or instead of) what a person typed: tag blocks such as
 * `<system-reminder>…</system-reminder>`, `<environment_context>…`, `<conversation_history>…`, and
 * fixed preamble lines of Claude Code / omo runs.
 */
const PREAMBLE_LINES = [
  /^the above is the conversation history/i,
  /^caveat: the messages below were generated/i,
  /^\[request interrupted/i,
];
/** Tags only a harness writes; any other markup in a prompt is what the person typed and stays. */
const HARNESS_TAGS =
  "system-reminder|environment_context|conversation_history|command-name|command-message|command-args|local-command-stdout|local-command-stderr|user-prompt-submit-hook|omo-[\\w-]+|ultrawork-mode|memory_notice|recalled-memory|untrusted_objective";
const TAG_BLOCK = new RegExp(`<(${HARNESS_TAGS})(?:\\s[^>]*)?>[\\s\\S]*?<\\/\\1>`, "g");
const LONE_TAG = new RegExp(`<\\/?(?:${HARNESS_TAGS})(?:\\s[^>]*)?>`, "g");

/** A user-role record that relays a tool's output (`Tool result (name, id=…):`), not a prompt. */
export function isRelayedToolResult(value: string): boolean {
  return /^tool result \(/i.test(value.trimStart());
}

/** What is left of a prompt once harness tag blocks and preamble lines are removed. */
export function typedText(value: string): string {
  let text = value;
  for (let pass = 0; pass < 4; pass += 1) {
    const next = text.replace(TAG_BLOCK, "\n");
    if (next === text) break;
    text = next;
  }
  return text
    .replace(LONE_TAG, "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !PREAMBLE_LINES.some((pattern) => pattern.test(line)))
    .join("\n");
}

/** A prompt with nothing a person wrote once the harness wrapping is removed. */
export function isWrapperPrompt(value: string): boolean {
  return typedText(value) === "";
}

/** One line naming a prompt: its first typed line, else its first line. */
export function promptTitle(value: string): string {
  const line = typedText(value).split("\n")[0] || value.trim().split(/\r?\n/)[0] || "";
  return line.length > 120 ? `${line.slice(0, 119)}…` : line;
}

/** Session key: the agent's session id, else the transcript file. */
function sessionKey(row: GridRow): string {
  return text(details(row).session_id) || row.sourcePath || "세션";
}

/** Rows in recorded order: time, then line in the transcript, then listing order. */
function ordered(rows: readonly GridRow[]): GridRow[] {
  return rows
    .map((row, index) => ({
      row,
      index,
      t: timeValue(rowTime(row)),
      line: Number(details(row).source_line) || 0,
    }))
    .sort((a, b) => {
      if (a.t !== null && b.t !== null && a.t !== b.t) return a.t - b.t;
      return a.line - b.line || a.index - b.index;
    })
    .map((x) => x.row);
}

export function groupAiSessions(rows: readonly GridRow[]): AiSession[] {
  const bySession = new Map<string, GridRow[]>();
  for (const row of rows) {
    if (!isAgentRow(row)) continue;
    const key = sessionKey(row);
    const list = bySession.get(key);
    if (list) list.push(row);
    else bySession.set(key, [row]);
  }
  const sessions: AiSession[] = [];
  for (const [id, list] of bySession) {
    const turns: AiTurn[] = [];
    const models: string[] = [];
    let cwd = "";
    let agent = "";
    for (const row of ordered(list)) {
      const d = details(row);
      cwd ||= text(d.cwd);
      agent ||= text(d.agent) || text(d.parser) || row.provider || "";
      const model = text(d.model);
      if (model && !models.includes(model)) models.push(model);
      if (isPrompt(row)) {
        const promptText = text(d.text);
        turns.push({
          prompt: row,
          promptText,
          automated: isWrapperPrompt(promptText),
          timestamp: rowTime(row),
          steps: [],
        });
        continue;
      }
      let turn = turns[turns.length - 1];
      if (!turn) {
        turn = { prompt: null, promptText: "", automated: false, timestamp: rowTime(row), steps: [] };
        turns.push(turn);
      }
      turn.steps.push(stepOf(row));
    }
    const times = turns.flatMap((t) => [t.timestamp, ...t.steps.map((s) => s.timestamp)]).filter(Boolean);
    const prompts = turns.filter((t) => t.prompt);
    const typed = prompts.find((t) => !t.automated);
    sessions.push({
      id,
      title: promptTitle((typed ?? prompts[0])?.promptText ?? "") || id,
      automated: prompts.length > 0 && !typed,
      agent,
      cwd,
      models,
      turns,
      firstTimestamp: (times[0] as string | undefined) ?? null,
      lastTimestamp: (times[times.length - 1] as string | undefined) ?? null,
    });
  }
  // Sessions a person typed in first (newest first), automated runs after them.
  return sessions.sort(
    (a, b) =>
      Number(a.automated) - Number(b.automated) ||
      (timeValue(b.lastTimestamp) ?? -1) - (timeValue(a.lastTimestamp) ?? -1) ||
      a.id.localeCompare(b.id),
  );
}
