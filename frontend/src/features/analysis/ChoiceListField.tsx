import { type ReactNode, useState } from "react";
import { runDisplayName } from "../../app/collections";
import type { useRuns } from "../../state/hooks";
import type { FieldSpec, FormValue } from "./analysisForm";

/** Runs another case can be compared with: completed and (when the server says) with a case DB. */
export function crossCaseChoice(run: {
  run_id: string;
  status?: unknown;
  case_db_available?: unknown;
  case_db?: unknown;
  cross_case_eligible?: unknown;
  cross_case_ineligible_reason?: unknown;
}): { eligible: boolean; reason?: string } {
  // The server's verdict (GET /api/runs `cross_case_eligible` + Korean reason) wins.
  if (run.cross_case_eligible === true) return { eligible: true };
  if (run.cross_case_eligible === false) {
    const reason =
      typeof run.cross_case_ineligible_reason === "string" && run.cross_case_ineligible_reason
        ? run.cross_case_ineligible_reason
        : "교차 케이스 비교에 쓸 수 없는 처리 작업입니다";
    return { eligible: false, reason };
  }
  // Older servers: completed runs only, and not when the case DB is known to be missing.
  if (run.status !== "completed") {
    const label =
      run.status === "failed"
        ? "실패한 처리 작업"
        : run.status === "running" || run.status === "queued"
          ? "아직 처리 중인 처리 작업"
          : "완료되지 않은 처리 작업";
    return { eligible: false, reason: `${label}이라 비교할 수 없습니다` };
  }
  const nested =
    run.case_db && typeof run.case_db === "object"
      ? (run.case_db as Record<string, unknown>).available
      : undefined;
  const available = typeof run.case_db_available === "boolean" ? run.case_db_available : nested;
  if (available === false) return { eligible: false, reason: "케이스 DB가 없어 비교할 수 없습니다" };
  return { eligible: true };
}

/** Checkbox list of an analysis option, or of the runs a cross-case comparison takes. */
export function ChoiceListField({
  field,
  value,
  onChange,
  onTouch,
  runs,
  runId,
  id,
  describedBy,
  invalid,
  help,
  errorLine,
}: {
  field: Extract<FieldSpec, { type: "multi" | "cases" }>;
  value: FormValue | undefined;
  onChange: (value: FormValue) => void;
  onTouch: () => void;
  runs: ReturnType<typeof useRuns>["runs"];
  runId: string;
  id: string;
  describedBy: string;
  invalid: boolean;
  help: ReactNode;
  errorLine: ReactNode;
}) {
  const [showIneligible, setShowIneligible] = useState(false);
  const list = Array.isArray(value) ? value : [];
  const choices: Array<{ id: string; label: string; reason?: string }> =
    field.type === "multi"
      ? field.choices
      : // The current run is always compared (the server adds it), so only other runs are offered;
        // failed / unfinished runs and runs without a case DB are listed disabled with the reason
        // (the server would 400 the whole request on them), after the eligible ones.
        runs
          .filter((run) => run.run_id !== runId)
          .map((run) => ({ run, choice: crossCaseChoice(run as Parameters<typeof crossCaseChoice>[0]) }))
          .sort((a, b) => Number(b.choice.eligible) - Number(a.choice.eligible))
          .map(({ run, choice }) => ({
            id: run.run_id,
            label: `${runDisplayName(run)} (${run.run_id.slice(0, 8)})`,
            ...(choice.eligible ? {} : { reason: choice.reason }),
          }));
  const toggle = (choice: string, on: boolean) => {
    onTouch();
    onChange(on ? [...list.filter((v) => v !== choice), choice] : list.filter((v) => v !== choice));
  };
  const renderChoice = (choice: (typeof choices)[number]) => (
    <label key={choice.id} className={choice.reason ? "is-unavailable" : undefined}>
      <input
        data-testid="field.checkbox.toggle"
        type="checkbox"
        checked={list.includes(choice.id)}
        disabled={Boolean(choice.reason) && !list.includes(choice.id)}
        onChange={(event) => toggle(choice.id, event.target.checked)}
      />{" "}
      {choice.label}
      {choice.reason ? <span className="analysis-help"> — {choice.reason}</span> : null}
    </label>
  );
  // Cross-case: the eligible runs first; the (often many) ineligible ones fold away behind a
  // disclosure — a ticked one stays visible so it can be unticked.
  const folded = field.type === "cases";
  const open = folded ? choices.filter((c) => !c.reason || list.includes(c.id)) : choices;
  const hidden = folded ? choices.filter((c) => c.reason && !list.includes(c.id)) : [];
  const currentRun = field.type === "cases" ? runs.find((run) => run.run_id === runId) : undefined;
  const hiddenId = `${id}-ineligible`;
  return (
    <fieldset className="case-field analysis-field" aria-describedby={describedBy} aria-invalid={invalid}>
      <legend>{field.label}</legend>
      {field.type === "cases" ? (
        <p className="analysis-help" data-testid="cross-case-current">
          <span className="badge info">현재 케이스</span>{" "}
          <strong title={runId}>
            {currentRun ? runDisplayName(currentRun) : runId.slice(0, 8)} ({runId.slice(0, 8)})
          </strong>{" "}
          — 항상 비교에 포함됩니다.
        </p>
      ) : null}
      <div className="analysis-choices">
        {open.length === 0 ? (
          <span className="analysis-help">
            {hidden.length ? "비교에 쓸 수 있는 다른 처리 작업이 없습니다." : "고를 항목이 없습니다."}
          </span>
        ) : null}
        {open.map(renderChoice)}
      </div>
      {hidden.length ? (
        <>
          <button
            data-testid="field.button.set-show-ineligible"
            type="button"
            className="button ghost"
            aria-expanded={showIneligible}
            aria-controls={hiddenId}
            onClick={() => setShowIneligible((v) => !v)}
          >
            {showIneligible
              ? `사용할 수 없는 처리 작업 ${hidden.length.toLocaleString("ko-KR")}개 숨기기`
              : `사용할 수 없는 처리 작업 ${hidden.length.toLocaleString("ko-KR")}개 보기`}
          </button>
          {showIneligible ? (
            <div className="analysis-choices" id={hiddenId} data-testid="cross-case-ineligible">
              {hidden.map(renderChoice)}
            </div>
          ) : null}
        </>
      ) : null}
      {help}
      {errorLine}
    </fieldset>
  );
}
