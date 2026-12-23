/**
 * 케이스 만들기 (AXIOM adoption E1, plan §3.1): a 3-step modal — 사건 정보 / 증거 추가 N (해시 검증 토글)
 * / 처리 옵션 (the quick-run dialog's option fields + a summary built from the exact request body).
 * 다음 on the evidence step pre-checks every path (`POST /api/cases/evidence-check`: path policy, kind,
 * runnable). 실행 creates the case, adds each evidence item and starts one run per RUNNABLE item
 * (register-only evidence, e.g. a .zip export, is saved and skipped with a notice), then opens the
 * first run's 접수 stage. A failure keeps what was already saved (the case, saved evidence) and
 * retrying continues from the failed call; an evidence 409 adopts the already-saved row.
 */

import { type KeyboardEvent, useEffect, useId, useRef } from "react";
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
  runIsActive,
  onClose,
  onNotice,
}: {
  runIsActive: boolean;
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const wizard = useCaseWizard({ runIsActive, onClose, onNotice });
  const {
    step,
    busy,
    error,
    info,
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
      <div className="case-actions">
        {step > 0 ? (
          <button type="button" className="button" disabled={busy} onClick={wizard.back}>
            이전
          </button>
        ) : null}
        <button type="button" className="button" onClick={onClose}>
          취소
        </button>
        {step < 2 ? (
          <ReasonButton
            className="button primary"
            reason={wizard.nextReason}
            onClick={next}
            data-testid="wizard-next"
          >
            다음
          </ReasonButton>
        ) : (
          <ReasonButton
            className="button primary"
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
      </div>
    </>
  );

  return (
    <Modal title="케이스 만들기" onClose={onClose} wide footer={footer}>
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
      <h3 id={stepTitleId} ref={stepTitle} tabIndex={-1} className="wizard-step-title">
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
            />
            <RunPlanGroupsField
              form={runForm}
              onChange={(skipGroups) => setRun("skipGroups", skipGroups)}
              onMemoryResidueChange={(enabled) => setRun("memoryResidue", enabled)}
              applied={wizard.appliedRunPlan}
              idPrefix={`${baseId}-run`}
            />
            {outputDirProblem ? (
              <p className="case-error" data-testid="wizard-output-dir-problem">
                {outputDirProblem}
              </p>
            ) : null}
            {registerOnly.length ? (
              <p className="case-reason" data-testid="wizard-skipped">
                등록만 하는 증거 {registerOnly.length}개 (
                {registerOnly.map((draft) => draft.evidenceNumber.trim()).join(", ")}) — 케이스에 저장하지만
                처리 작업은 시작하지 않습니다.
              </p>
            ) : null}
            <h4 className="wizard-summary-title">요약</h4>
            <dl className="detail-grid" aria-label="사건 정보 요약">
              <dt>사건 번호</dt>
              <dd>{info.caseNumber.trim()}</dd>
              <dt>사건명</dt>
              <dd>{info.name.trim() || info.caseNumber.trim()}</dd>
              {info.caseType.trim() ? (
                <>
                  <dt>사건 유형</dt>
                  <dd>{info.caseType.trim()}</dd>
                </>
              ) : null}
              {info.examiner.trim() ? (
                <>
                  <dt>검사관</dt>
                  <dd>{info.examiner.trim()}</dd>
                </>
              ) : null}
            </dl>
            <table className="data-table dash-table" aria-label="증거 요약">
              <thead>
                <tr>
                  <th scope="col">증거 번호</th>
                  <th scope="col">종류</th>
                  <th scope="col">경로</th>
                  <th scope="col">해시 검증</th>
                  <th scope="col">처리 작업</th>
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
                        ? `등록만 — ${freshChecks[draft.key]?.reason ?? ""}`
                        : freshChecks[draft.key]?.unverified
                          ? "시작 (서버에서 확인)"
                          : "시작"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <table className="data-table dash-table" aria-label="처리 옵션 요약" data-testid="wizard-summary">
              <thead>
                <tr>
                  <th scope="col">처리 옵션</th>
                  <th scope="col">값</th>
                </tr>
              </thead>
              <tbody>
                {wizard.summary.map((row) => (
                  <tr key={row.key} data-key={row.key}>
                    <th scope="row">{row.label}</th>
                    <td>{row.value}</td>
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
