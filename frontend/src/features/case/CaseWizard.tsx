/**
 * 케이스 만들기 (AXIOM adoption E1, plan §3.1): a 3-step modal — 사건 정보 / 증거 추가 N (해시 검증 토글)
 * / 처리 옵션 (the quick-run dialog's option fields + a summary built from the exact request body).
 * 다음 on the evidence step pre-checks every path (`POST /api/cases/evidence-check`: path policy, kind,
 * runnable). 실행 creates the case, adds each evidence item and starts one run per RUNNABLE item
 * (register-only evidence, e.g. a .zip export, is saved and skipped with a notice), then opens the
 * first run's 접수 stage. A failure keeps what was already saved (the case, saved evidence) and
 * retrying continues from the failed call; an evidence 409 adopts the already-saved row.
 */

import { type KeyboardEvent, useEffect, useId, useRef, useState } from "react";
import { ErrorText } from "./ErrorText";
import { Modal } from "./Modal";
import { ReasonButton } from "./ReasonButton";
import { RunOptionsFields } from "./RunOptionsFields";
import { RunPlanGroupsField } from "./RunPlanGroupsField";
import { useCaseWizard } from "./useCaseWizard";
import { WizardEvidenceStep } from "./WizardEvidenceStep";
import { WizardInfoStep } from "./WizardInfoStep";
import { EVIDENCE_TYPE_LABEL, outputDirReason, WIZARD_STEPS } from "./wizardModel";

const INPUT_TYPES_WITHOUT_ENTER = new Set(["checkbox", "radio", "button", "submit", "reset", "file"]);

export function CaseWizard({
  onClose,
  onNotice,
}: {
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const wizard = useCaseWizard({ onClose, onNotice });
  const [leaving, setLeaving] = useState(false);
  const leaveText = wizard.busy
    ? "저장과 처리 시작은 닫아도 계속됩니다."
    : wizard.caseLocked
      ? "케이스는 이미 저장했습니다. 닫으면 저장하지 않은 입력만 사라집니다."
      : "닫으면 입력한 내용이 사라집니다.";
  const leave = () => (wizard.filled ? setLeaving(true) : onClose());
  const {
    step,
    busy,
    error,
    runForm,
    setRun,
    freshChecks,
    sortedDrafts,
    toRun,
    registerOnly,
    next,
    submit,
    submitReason,
  } = wizard;
  const outputDirProblem = outputDirReason(runForm.outputDir, toRun.length);
  const baseId = useId();
  const stepTitleId = `${baseId}-step-title`;
  const stepTitle = useRef<HTMLHeadingElement>(null);
  const shownStep = useRef(step);
  useEffect(() => {
    // Moving between steps puts focus on the new step's heading (the modal keeps focus inside).
    if (shownStep.current !== step) stepTitle.current?.focus();
    shownStep.current = step;
  }, [step]);
  const quit = useRef<HTMLButtonElement>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: the button in this place is another one after the question.
  useEffect(() => {
    if (document.activeElement === document.body) quit.current?.focus();
  }, [leaving]);
  const { info, drafts } = wizard;
  // biome-ignore lint/correctness/useExhaustiveDependencies: any change of the form means that it is being worked on again.
  useEffect(() => setLeaving(false), [step, info, drafts, runForm]);

  /** Enter in a one-line field = 다음 (or 실행 on the last step); IME composition Enter is ignored. */
  const onFormKeyDown = (event: KeyboardEvent<HTMLFormElement>) => {
    if (event.key !== "Enter" || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey) return;
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    const target = event.target;
    if (!(target instanceof HTMLInputElement) || INPUT_TYPES_WITHOUT_ENTER.has(target.type)) return;
    event.preventDefault();
    if (step < 2) next();
    else void submit();
  };

  const footer = (
    <>
      {error ? <ErrorText>{error}</ErrorText> : null}
      {leaving ? <ErrorText>{leaveText}</ErrorText> : null}
      {step > 0 ? (
        <button type="button" className="button roomy" disabled={busy} onClick={wizard.back}>
          이전
        </button>
      ) : null}
      {leaving ? (
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            {busy ? "닫기" : "버리고 닫기"}
          </button>
          <button ref={quit} type="button" className="button roomy" onClick={() => setLeaving(false)}>
            계속 입력
          </button>
        </>
      ) : (
        <button ref={quit} type="button" className="button roomy" onClick={leave}>
          취소
        </button>
      )}
      {step < 2 ? (
        <ReasonButton
          className="button primary roomy"
          reason={wizard.nextReason}
          quiet
          onMouseDown={wizard.showErrors}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") wizard.showErrors();
          }}
          onClick={next}
          data-testid="wizard-next"
        >
          다음
        </ReasonButton>
      ) : (
        <ReasonButton
          className="button primary roomy"
          reason={submitReason}
          onClick={() => void submit()}
          data-testid="wizard-submit"
        >
          {busy
            ? "실행 중…"
            : toRun.length
              ? `실행 (처리 작업 ${toRun.length}개)`
              : "케이스만 만들기 (처리 작업 없음)"}
        </ReasonButton>
      )}
    </>
  );

  return (
    <Modal title="케이스 만들기" onClose={leave} wide footer={footer}>
      <ol className="wizard-steps" aria-label="케이스 만들기 단계">
        {WIZARD_STEPS.map((label, index) => (
          <li
            key={label}
            className={`wizard-step${index === step ? " current" : index < step ? " done" : ""}`}
            aria-current={index === step ? "step" : undefined}
          >
            <span className="wizard-step-num" aria-hidden="true">
              {index + 1}
            </span>
            {label}
            {index < step ? <span className="visually-hidden"> (완료)</span> : null}
          </li>
        ))}
      </ol>
      <h3 id={stepTitleId} ref={stepTitle} tabIndex={-1} className="visually-hidden">
        {step + 1}단계 · {WIZARD_STEPS[step]}
      </h3>

      {/* Enter in a one-line field moves on (다음) or starts the runs on the last step (onFormKeyDown);
          textareas, switches and buttons keep Enter. The hidden submit button keeps implicit
          submission defined for assistive tech that submits the form directly. */}
      <form
        className="wizard-form"
        noValidate
        onKeyDown={onFormKeyDown}
        onSubmit={(event) => {
          event.preventDefault();
          if (step < 2) next();
          else void submit();
        }}
      >
        <button type="submit" hidden tabIndex={-1} aria-hidden="true">
          {step < 2 ? "다음" : "실행"}
        </button>
        {step === 0 ? <WizardInfoStep baseId={baseId} titleId={stepTitleId} wizard={wizard} /> : null}
        {step === 1 ? <WizardEvidenceStep baseId={baseId} titleId={stepTitleId} wizard={wizard} /> : null}
        {step === 2 ? (
          <section aria-labelledby={stepTitleId} className="wizard-panel" data-testid="wizard-step-options">
            <RunOptionsFields
              form={runForm}
              errors={wizard.runErrors}
              onChange={setRun}
              advanced={wizard.advanced}
              onAdvancedChange={wizard.setAdvanced}
              idPrefix={`${baseId}-run`}
              output={wizard.output}
            >
              <RunPlanGroupsField
                form={runForm}
                onChange={(skipGroups) => setRun("skipGroups", skipGroups)}
                onMemoryResidueChange={(enabled) => setRun("memoryResidue", enabled)}
                applied={wizard.appliedRunPlan}
                idPrefix={`${baseId}-run`}
              />
            </RunOptionsFields>
            {outputDirProblem ? (
              <p className="error-text" data-testid="wizard-output-dir-problem">
                {outputDirProblem}
              </p>
            ) : null}
            {registerOnly.length ? (
              <p className="case-reason" data-testid="wizard-skipped">
                등록만 하는 증거 {registerOnly.length}개 (
                {registerOnly.map((draft) => draft.evidenceNumber.trim()).join(", ")})는 케이스에 저장하지만
                처리 작업은 시작하지 않습니다.
              </p>
            ) : null}
            <table className="data-table" aria-label="증거 요약">
              <thead>
                <tr>
                  <th scope="col" style={{ whiteSpace: "nowrap" }}>
                    증거 번호
                  </th>
                  <th scope="col" style={{ whiteSpace: "nowrap" }}>
                    종류
                  </th>
                  <th scope="col" style={{ whiteSpace: "nowrap" }}>
                    경로
                  </th>
                  <th scope="col" style={{ whiteSpace: "nowrap" }}>
                    해시
                  </th>
                  <th scope="col" style={{ whiteSpace: "nowrap" }}>
                    처리 작업
                  </th>
                </tr>
              </thead>
              <tbody>
                {sortedDrafts.map((draft) => (
                  <tr key={draft.key}>
                    <td>{draft.evidenceNumber.trim()}</td>
                    <td>{EVIDENCE_TYPE_LABEL[draft.sourceType]}</td>
                    <td className="mono break-all">{draft.path.trim()}</td>
                    <td>
                      {draft.verifyHash ? (draft.expectedHash.trim() ? "기대값 비교" : "계산") : "안 함"}
                    </td>
                    <td>
                      {freshChecks[draft.key]?.runnable === false
                        ? `등록만: ${freshChecks[draft.key]?.reason ?? ""}`
                        : freshChecks[draft.key]?.unverified
                          ? "시작 (서버에서 확인)"
                          : "시작"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        ) : null}
      </form>
    </Modal>
  );
}
