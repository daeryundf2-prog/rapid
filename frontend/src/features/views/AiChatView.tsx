/**
 * AI 대화 보기: AI agent records as sessions of prompt → result turns (aiChat.ts). Left: the
 * sessions (agent, working folder, first prompt). Right: one card per prompt, the prompt on top and
 * what the agent answered and did beneath it (replies, tool calls with their command, folded tool
 * output). Clicking a block puts its row in the viewer, so R/I/X/B and the tag keys mark it.
 */

import { useMemo, useState } from "react";
import { VerdictGlyph } from "../../components/VerdictGlyph";
import type { GridRow } from "../../contracts/collection";
import { encodeRowRef } from "../../contracts/rowRef";
import { useViewerTarget } from "../grid/adapter";
import { rowMark } from "../grid/columns/common";
import { buildViewerTarget } from "../grid/gridCommands";
import { errorText } from "../viewer/useAsync";
import { type AiSession, type AiStep, groupAiSessions, isAgentRow, typedText } from "./aiChat";
import { highlightParts, highlightTerms } from "./chat";
import { useAutoLoad, useViewRows } from "./useViewRows";
import { EmptyState, ErrorState, LoadingCard } from "./ViewState";

export const AI_CHAT_AUTOLOAD_ROWS = 10_000;

function Highlighted({ text, terms }: { text: string; terms: readonly string[] }) {
  return (
    <>
      {highlightParts(text, terms).map((part, i) =>
        part.hit ? (
          // biome-ignore lint/suspicious/noArrayIndexKey: parts are positional and never reordered
          <mark key={i} className="chat-hit">
            {part.text}
          </mark>
        ) : (
          // biome-ignore lint/suspicious/noArrayIndexKey: parts are positional and never reordered
          <span key={i}>{part.text}</span>
        ),
      )}
    </>
  );
}

/** Text longer than this is folded to its start with a 전체 보기 toggle (wrapper prompts run to pages). */
export const AI_TEXT_FOLD = 600;
/** …and so is text of more lines than this (JSON payloads are short lines, many of them). */
export const AI_LINE_FOLD = 12;

function Folded({ text, terms, code }: { text: string; terms: readonly string[]; code?: boolean }) {
  const [open, setOpen] = useState(false);
  const lines = text.split("\n");
  const long = text.length > AI_TEXT_FOLD || lines.length > AI_LINE_FOLD;
  const head = lines.slice(0, AI_LINE_FOLD).join("\n");
  const shown = long && !open ? `${head.length > AI_TEXT_FOLD ? head.slice(0, AI_TEXT_FOLD) : head}…` : text;
  const body = <Highlighted text={shown} terms={terms} />;
  return (
    <>
      {code ? <pre className="ai-code">{body}</pre> : <span className="ai-text">{body}</span>}
      {long ? (
        <button type="button" className="ai-fold" data-testid="ai-fold" onClick={() => setOpen(!open)}>
          {open ? "접기" : `전체 보기 (${text.length.toLocaleString("ko-KR")}자)`}
        </button>
      ) : null}
    </>
  );
}

/** A prompt as asked (harness wrapping removed), with the recorded text one click away. */
function PromptBody({ text, terms }: { text: string; terms: readonly string[] }) {
  const typed = typedText(text);
  const [raw, setRaw] = useState(false);
  const wrapped = typed !== "" && typed !== text.trim();
  return (
    <>
      <Folded key={raw ? "raw" : "typed"} text={raw || !typed ? text : typed} terms={terms} />
      {wrapped ? (
        <button type="button" className="ai-fold" data-testid="ai-raw" onClick={() => setRaw(!raw)}>
          {raw ? "입력한 내용만 보기" : "원문 보기 (자동 추가된 문맥 포함)"}
        </button>
      ) : null}
    </>
  );
}

function shortTime(value: string | null): string {
  if (!value) return "시각 없음";
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) return value;
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function Mark({ row }: { row: GridRow }) {
  const mark = rowMark(row);
  return mark ? (
    <span className="ai-mark">
      <VerdictGlyph status={mark.id} withLabel />
    </span>
  ) : null;
}

function StepBlock({
  step,
  terms,
  selected,
  onPick,
}: {
  step: AiStep;
  terms: readonly string[];
  selected: boolean;
  onPick: (row: GridRow) => void;
}) {
  const label =
    step.kind === "tool-call"
      ? `도구 호출${step.toolName ? ` · ${step.toolName}` : ""}`
      : step.kind === "tool-result"
        ? `도구 결과${step.toolName ? ` · ${step.toolName}` : ""}`
        : step.kind === "reply"
          ? `AI 응답${step.model ? ` · ${step.model}` : ""}`
          : "기록";
  return (
    <div className={`ai-step ai-step-${step.kind}`} data-selected={selected ? "" : undefined}>
      {/* The head button covers the whole card (CSS); 전체 보기 sits above it. */}
      <button type="button" className="ai-card-hit" aria-pressed={selected} onClick={() => onPick(step.row)}>
        <span className="ai-step-head">
          <span className="ai-step-label">{label}</span>
          <time className="ai-time">{shortTime(step.timestamp)}</time>
          <Mark row={step.row} />
        </span>
      </button>
      <Folded
        text={step.text || "(내용 없음)"}
        terms={terms}
        code={step.kind === "tool-call" || step.kind === "tool-result"}
      />
    </div>
  );
}

function SessionThread({
  session,
  terms,
  selectedKey,
  onPick,
}: {
  session: AiSession;
  terms: readonly string[];
  selectedKey: string;
  onPick: (row: GridRow) => void;
}) {
  const prompts = session.turns.filter((turn) => turn.prompt).length;
  return (
    <section className="ai-thread" aria-label={`AI 세션 ${session.id}`}>
      <header className="chat-thread-head">
        <span className="chat-thread-title" title={session.title}>
          {session.title}
        </span>
        <span className="chat-list-meta">
          {[
            session.automated ? "자동 실행" : "",
            session.agent,
            session.cwd ? `작업 폴더 ${session.cwd}` : "",
            session.models.length ? `모델 ${session.models.join(", ")}` : "",
            `프롬프트 ${prompts}개`,
          ]
            .filter(Boolean)
            .join(" · ")}
        </span>
      </header>
      <ol className="ai-turns" data-testid="ai-turns">
        {session.turns.map((turn, index) => (
          <li
            // biome-ignore lint/suspicious/noArrayIndexKey: turn order is the identity within a session
            key={index}
            className="ai-turn"
            data-testid="ai-turn"
          >
            {turn.prompt ? (
              <div
                className="ai-prompt"
                data-selected={encodeRowRef(turn.prompt.ref) === selectedKey ? "" : undefined}
              >
                <button
                  type="button"
                  className="ai-card-hit"
                  aria-pressed={encodeRowRef(turn.prompt.ref) === selectedKey}
                  onClick={() => turn.prompt && onPick(turn.prompt)}
                >
                  <span className="ai-step-head">
                    <span className="ai-step-label">
                      {turn.automated ? "자동 입력" : "프롬프트"} {index + 1}
                    </span>
                    <time className="ai-time">{shortTime(turn.timestamp)}</time>
                    <Mark row={turn.prompt} />
                  </span>
                </button>
                <PromptBody text={turn.promptText} terms={terms} />
              </div>
            ) : (
              <p className="ai-orphan">프롬프트 없이 기록된 에이전트 동작</p>
            )}
            {turn.steps.length ? (
              <div className="ai-steps">
                {turn.steps.map((step) => (
                  <StepBlock
                    key={step.row.rowKey}
                    step={step}
                    terms={terms}
                    selected={encodeRowRef(step.row.ref) === selectedKey}
                    onPick={onPick}
                  />
                ))}
              </div>
            ) : (
              <p className="ai-orphan">기록된 응답 없음</p>
            )}
          </li>
        ))}
      </ol>
    </section>
  );
}

export function AiChatView() {
  const { cq, rows, runId, q } = useViewRows({ predicate: isAgentRow, textFilter: false });
  const capped = useAutoLoad(cq, true, AI_CHAT_AUTOLOAD_ROWS);
  const allSessions = useMemo(() => groupAiSessions(rows), [rows]);
  // Sub-agent / memory runs a harness started (no prompt a person typed): listed after the typed
  // sessions, and hidden on request.
  const [hideAutomated, setHideAutomated] = useState(false);
  const automatedCount = allSessions.filter((item) => item.automated).length;
  const sessions = useMemo(
    () => (hideAutomated ? allSessions.filter((item) => !item.automated) : allSessions),
    [allSessions, hideAutomated],
  );
  const terms = useMemo(() => highlightTerms(q), [q]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const { target, publishFocusedRow } = useViewerTarget();
  const session = sessions.find((s) => s.id === selectedId) ?? sessions[0];
  const selectedKey = target ? encodeRowRef(target.ref) : "";

  const pick = (row: GridRow) => {
    if (!runId) return;
    publishFocusedRow(row, buildViewerTarget(runId, row));
  };

  if (cq.error && cq.loadedCount === 0) {
    return (
      <ErrorState message={`AI 기록을 불러오지 못했습니다. ${errorText(cq.error)}`} onRetry={cq.refetch} />
    );
  }
  if (cq.isLoading) return <LoadingCard label="AI 대화를 불러오는 중…" />;
  if (!session) {
    if (cq.isFetching || (cq.canLoadMore && !capped)) {
      return (
        <LoadingCard label={`AI 기록을 찾는 중… (행 ${cq.loadedCount.toLocaleString("ko-KR")}개 확인)`} />
      );
    }
    return (
      <EmptyState
        title="이 노드에는 AI 대화 기록이 없습니다."
        hint="AI 에이전트 파서가 메시지 행을 만든 노드에서 AI 대화 보기를 사용할 수 있습니다."
      />
    );
  }

  return (
    <div className="view-pane chat-view ai-chat-view" data-testid="ai-chat-view">
      <div className="view-toolbar">
        <span className="view-count">
          AI 세션 {sessions.length.toLocaleString("ko-KR")}개 · 기록 {rows.length.toLocaleString("ko-KR")}건
          {cq.isFetching ? " · 불러오는 중…" : ""}
        </span>
        {automatedCount ? (
          <label className="view-field" data-testid="ai-hide-automated">
            <input
              type="checkbox"
              checked={hideAutomated}
              onChange={(event) => setHideAutomated(event.target.checked)}
            />
            자동 실행 세션 숨기기 ({automatedCount.toLocaleString("ko-KR")}개)
          </label>
        ) : null}
        {capped ? (
          <button type="button" className="view-link" onClick={cq.loadMore}>
            더 불러오기
          </button>
        ) : null}
      </div>
      <div className="chat-layout">
        <div className="chat-list" role="listbox" aria-label={`AI 세션 목록, ${sessions.length}개`}>
          {sessions.map((item) => {
            return (
              <div
                key={item.id}
                role="option"
                tabIndex={0}
                className="chat-list-item"
                aria-selected={item.id === session.id}
                onClick={() => setSelectedId(item.id)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    setSelectedId(item.id);
                  }
                }}
              >
                <span className="chat-list-title" title={item.title}>
                  {item.title}
                </span>
                <span className="chat-list-meta">
                  {[
                    item.automated ? "자동 실행" : "",
                    item.agent,
                    `프롬프트 ${item.turns.filter((t) => t.prompt).length}개`,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </span>
                <span className="chat-list-meta">
                  {shortTime(item.firstTimestamp)} ~ {shortTime(item.lastTimestamp)}
                </span>
              </div>
            );
          })}
        </div>
        <SessionThread session={session} terms={terms} selectedKey={selectedKey} onPick={pick} />
      </div>
    </div>
  );
}
