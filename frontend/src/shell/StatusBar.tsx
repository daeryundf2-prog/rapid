import { useEffect, useRef, useState } from "react";
import { announce } from "../a11y";
import { normalizeRunStatus, RETRYABLE_RUN_STATUSES } from "../api/runs";
import type { RunWithProgress } from "../api/runsProgress";
import { runDisplayName } from "../app/collections";
import { CommandButton } from "../commands/CommandButton";
import { StatusBadge, statusLabel } from "../components/Badge";
import { MenuButton } from "../components/MenuButton";
import "../components/status.css";
import { Icon } from "../icons";
import { serializeRoute } from "../router";
import { useRuns, useTimezone } from "../state/hooks";
import { isRunActive } from "../state/slices/runs";
import { useAppStore } from "../state/store";
import { tzOffsetLabel } from "../utils/time";
import { ContextHint } from "./ContextHint";
import { ServerActor } from "./ServerActor";
import { Slot } from "./slots";

const NOTICE_MS = 6000;

export function formatElapsed(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  const total = Math.floor(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const mm = String(m).padStart(2, "0");
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

/** Heartbeat age after which a running run reads "응답 없음" (the server's `stale` threshold). */
export const STALE_HEARTBEAT_MS = 90_000;

const n = (value: number) => value.toLocaleString("ko-KR");

/**
 * Run-plan progress (R4 V1): "그룹 7/23 · 태스크 19/36 · 실행 중: 이벤트 로그(12,340행) · 건너뜀 3".
 * `groups` / `tasks` of `plan_counts` are totals; the rest are task counts. The finished-group
 * count is shown only when the server sends one (`groups_done`).
 */
export function planProgressText(progress: RunWithProgress["progress"]): string {
  const counts = progress?.plan_counts;
  if (!counts || typeof counts.tasks !== "number") return "";
  const parts: string[] = [];
  if (typeof counts.groups === "number") {
    parts.push(
      typeof counts.groups_done === "number"
        ? `그룹 ${n(counts.groups_done)}/${n(counts.groups)}`
        : `그룹 ${n(counts.groups)}`,
    );
  }
  const finished =
    (counts.completed ?? 0) +
    (counts.partial ?? 0) +
    (counts.failed ?? 0) +
    (counts.skipped ?? 0) +
    (counts.cancelled ?? 0);
  parts.push(`태스크 ${n(finished)}/${n(counts.tasks)}`);
  const current = (progress?.current ?? []).slice(0, 3);
  if (current.length) {
    parts.push(
      `실행 중: ${current
        .map((task) => {
          const label = task.label || task.task;
          return typeof task.rows_so_far === "number" ? `${label}(${n(task.rows_so_far)}행)` : label;
        })
        .join(", ")}`,
    );
  } else if (progress?.running?.length) {
    parts.push(
      `실행 중: ${progress.running.slice(0, 3).join(", ")}${progress.running.length > 3 ? " 외" : ""}`,
    );
  }
  if (counts.skipped) parts.push(`건너뜀 ${n(counts.skipped)}`);
  if (counts.cancelled) parts.push(`취소 ${n(counts.cancelled)}`);
  if (counts.failed) parts.push(`실패 ${n(counts.failed)}`);
  return parts.join(" · ");
}

/**
 * "응답 없음 · 마지막 신호 3분 전" when an active run's heartbeat stopped (server `stale`, or the
 * heartbeat is older than 90 s); "" otherwise.
 */
export function staleText(run: RunWithProgress, now: number): string {
  if (!isRunActive(run)) return "";
  const beat = run.progress?.heartbeat_at ? Date.parse(run.progress.heartbeat_at) : Number.NaN;
  const age = Number.isFinite(beat) ? now - beat : Number.NaN;
  const stale = run.progress?.stale === true || (Number.isFinite(age) && age > STALE_HEARTBEAT_MS);
  if (!stale) return "";
  if (!Number.isFinite(age)) return "응답 없음";
  const minutes = Math.max(1, Math.floor(age / 60_000));
  return `응답 없음 · 마지막 신호 ${n(minutes)}분 전`;
}

/** Plain-language progress line for a run (also the live-region sentence). */
export function progressText(run: RunWithProgress): string {
  const p = run.progress;
  const plan = planProgressText(p);
  if (plan) return plan;
  const parts: string[] = [];
  if (p?.stage) parts.push(p.stage);
  if (typeof p?.total_count === "number" && p.total_count > 0) {
    parts.push(`provider ${p.completed_count ?? 0}/${p.total_count}`);
  }
  if (p?.running?.length)
    parts.push(`실행 중: ${p.running.slice(0, 3).join(", ")}${p.running.length > 3 ? " 외" : ""}`);
  return parts.join(" · ");
}

function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
  return now;
}

function RunProgress({ run }: { run: RunWithProgress }) {
  const active = isRunActive(run);
  const now = useNow(active);
  const started = run.created_at ? Date.parse(run.created_at) : Number.NaN;
  const errors = run.progress?.error_count ?? 0;
  const planCounts = run.progress?.plan_counts;
  const planTotal = typeof planCounts?.tasks === "number" ? planCounts.tasks : 0;
  const total = planTotal || (run.progress?.total_count ?? 0);
  const done = planTotal
    ? (planCounts?.completed ?? 0) +
      (planCounts?.partial ?? 0) +
      (planCounts?.failed ?? 0) +
      (planCounts?.skipped ?? 0) +
      (planCounts?.cancelled ?? 0)
    : (run.progress?.completed_count ?? 0);
  const text = progressText(run);
  const stale = staleText(run, now);

  // Announce stage / status transitions only (not every poll).
  const stage = run.progress?.stage ?? "";
  const status = normalizeRunStatus(run.status);
  const name = runDisplayName(run);
  const retryable = RETRYABLE_RUN_STATUSES.has(status);
  const announced = useRef<string | null>(null);
  useEffect(() => {
    const sentence = `런 ${name}: ${stage || statusLabel(status)}`;
    // Skip the first render (opening a case is not news); announce transitions only.
    if (announced.current !== null && announced.current !== sentence) announce(sentence);
    announced.current = sentence;
  }, [status, stage, name]);

  const [staleHead, ...staleAge] = stale.split(" · ");

  // "런 682636ce… · 완료 · 오류 0", then the run actions as their own group (visual-polish §0).
  // The bar folds the lower-priority facts first as it narrows (#121 review, shell.css): the plan
  // line yields with "…" (진행 상세 has it all), then the elapsed time, the heartbeat age, "서버
  // 재시작" and the run id step aside, so the status, 오류 n and the run's action stay on the bar.
  return (
    <div className="status-run" data-testid="status-run">
      <span className="status-group">
        <span className="mono status-run-id" title={run.run_id}>
          런 {run.run_id.slice(0, 8)}…
        </span>
        <StatusSep className="status-run-id" />
        <StatusBadge status={String(run.status)} />
        {text ? (
          // The divider rides inside the line, so a line squeezed to nothing leaves no double rule.
          <span className="status-text status-plan" title={text}>
            <span>
              <StatusSep />
              <span>{text}</span>
            </span>
          </span>
        ) : null}
        {/* A run whose heartbeat stopped is not moving: 응답 없음 replaces its progress bar. */}
        {active && total > 0 && !stale ? (
          <progress
            className="status-progress"
            max={total}
            value={Math.min(done, total)}
            aria-label={planTotal ? "태스크 진행률" : "provider 진행률"}
          />
        ) : null}
        {stale ? (
          <>
            <StatusSep />
            <span className="status-errors" data-testid="status-stale" title={stale}>
              {staleHead}
              {staleAge.length ? <span className="status-stale-age"> · {staleAge.join(" · ")}</span> : null}
            </span>
          </>
        ) : null}
        {status === "interrupted" ? (
          <>
            <StatusSep className="status-restart" />
            <span className="status-restart">서버 재시작</span>
          </>
        ) : null}
        {active && Number.isFinite(started) ? (
          <>
            <StatusSep className="status-elapsed" />
            <span className="status-elapsed">{formatElapsed(now - started)} 경과</span>
          </>
        ) : null}
        <StatusSep />
        <span className={errors > 0 ? "status-errors" : undefined}>오류 {errors}</span>
      </span>
      {/* Run actions only when they apply (review #8): 취소 while running, 재시도 after a failure;
          an interrupted or cancelled run resumes (R4 V1). */}
      {active || retryable ? (
        <span className="status-group status-actions">
          {active ? (
            <>
              <a
                className="button ghost"
                href={serializeRoute({ runId: run.run_id, collection: "process" })}
                data-testid="run-plan-open"
              >
                진행 상세…
              </a>
              <CommandButton command="case.cancel" label="취소" variant="ghost" testId="run-cancel" />
            </>
          ) : null}
          {status === "interrupted" || status === "cancelled" ? (
            <CommandButton command="run.resume" label="이어서 실행" variant="ghost" testId="run-resume" />
          ) : null}
          {status === "failed" ? (
            <CommandButton command="case.retry" label="재시도" variant="ghost" testId="run-retry" />
          ) : null}
        </span>
      ) : null}
    </div>
  );
}

/** Visual separator between status-bar facts (not read out): a 1px × 14px rule (review #8). */
function StatusSep({ className }: { className?: string }) {
  return <span className={className ? `status-sep ${className}` : "status-sep"} aria-hidden="true" />;
}

const TZ_OPTIONS: ReadonlyArray<[string, string]> = [
  ["utc", "UTC"],
  ["local", "브라우저 로컬"],
  ["Asia/Seoul", "서울 (Asia/Seoul)"],
  ["America/New_York", "뉴욕"],
  ["Europe/London", "런던"],
];

/** "시간대 UTC+09:00" with a select that changes the global display timezone (X4). */
export function TimezoneControl() {
  const { timezone, setTimezone } = useTimezone();
  const known = TZ_OPTIONS.some(([value]) => value === timezone);
  return (
    <label className="status-tz" data-testid="status-tz">
      <span>시간대 {tzOffsetLabel(timezone)}</span>
      <select aria-label="표시 시간대" value={timezone} onChange={(event) => setTimezone(event.target.value)}>
        {known ? null : <option value={timezone}>{timezone}</option>}
        {TZ_OPTIONS.map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
    </label>
  );
}

/**
 * Narrow windows (F22): the timezone moves behind one small menu so the run status and the
 * error count keep their room; the trigger still names the zone ("UTC+09:00").
 */
export function TimezoneMenu() {
  const { timezone, setTimezone } = useTimezone();
  const known = TZ_OPTIONS.some(([value]) => value === timezone);
  const options: ReadonlyArray<[string, string]> = known ? TZ_OPTIONS : [[timezone, timezone], ...TZ_OPTIONS];
  return (
    <span className="status-tz-menu" data-testid="status-tz-menu">
      <MenuButton
        label={`표시 시간대: ${tzOffsetLabel(timezone)}`}
        triggerClassName="button ghost status-tz-trigger"
        placement="above"
        items={options.map(([value, label]) => ({
          id: value,
          label,
          checked: value === timezone,
          onSelect: () => setTimezone(value),
        }))}
      >
        <Icon name="clock" />
        <span>{tzOffsetLabel(timezone).replace(/^UTC/, "")}</span>
      </MenuButton>
    </span>
  );
}

/** Bottom status bar (plan U8): run progress, cancel/retry, connection, last command notice. */
export function StatusBar() {
  const { runs, runsStatus, currentRun } = useRuns();
  const notice = useAppStore((s) => s.notice);
  const clearNotice = useAppStore((s) => s.clearNotice);
  const activeCount = runs.filter(isRunActive).length;

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(clearNotice, NOTICE_MS);
    return () => window.clearTimeout(timer);
  }, [notice, clearNotice]);

  return (
    <footer className="statusbar" data-testid="statusbar">
      {currentRun ? (
        <RunProgress run={currentRun} />
      ) : (
        <span data-testid="status-run-count">케이스 {runs.length}건</span>
      )}
      {activeCount > 0 && (!currentRun || !isRunActive(currentRun)) ? (
        <span>실행 중 런 {activeCount}건</span>
      ) : null}
      <Slot name="status-extra" />
      {/* 지금 어디 · 판정 대상 · 쓸 수 있는 키 (F15); it yields first when the bar is narrow. */}
      <ContextHint />
      <span className="statusbar-spacer" />
      <ServerActor />
      <TimezoneControl />
      <TimezoneMenu />
      <StatusSep />
      <span className="status-connection-wrap">
        <span
          className={`status-dot ${runsStatus === "error" ? "danger" : runsStatus === "loading" ? "" : "ok"}`}
          aria-hidden="true"
        />
        <span className={`status-connection ${runsStatus}`} data-testid="status-connection">
          {runsStatus === "error" ? "연결 끊김" : runsStatus === "loading" ? "연결 중…" : "연결됨"}
        </span>
      </span>
    </footer>
  );
}
