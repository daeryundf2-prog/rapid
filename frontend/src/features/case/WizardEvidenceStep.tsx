import { EvidenceFields } from "./EvidenceFields";
import { ReasonButton } from "./ReasonButton";
import type { CaseWizardState } from "./useCaseWizard";
import { newEvidenceDraft, validateEvidenceDraft } from "./wizardModel";

/** 2단계 · 증거 추가: one fieldset per evidence item, with its pre-check result. */
export function WizardEvidenceStep({
  baseId,
  titleId,
  wizard,
}: {
  baseId: string;
  titleId: string;
  wizard: CaseWizardState;
}) {
  const { drafts, setDrafts, freshChecks, savedEvidence, evidenceAttempted, evidenceReason, checking } =
    wizard;
  return (
    <section aria-labelledby={titleId} className="wizard-panel" data-testid="wizard-step-evidence">
      <p className="case-reason">증거 {drafts.length}개 · 증거마다 처리 작업 1개를 시작합니다.</p>
      {drafts.map((draft, index) => {
        const saved = savedEvidence[draft.key];
        const label = draft.evidenceNumber.trim() || `${index + 1}번째`;
        const check = freshChecks[draft.key];
        return (
          <fieldset key={draft.key} className="case-evidence" data-testid="wizard-evidence">
            <legend>증거 {label}</legend>
            {saved ? <p className="case-reason">케이스에 저장됨 · {saved}</p> : null}
            {check && !check.ok ? (
              <p className="case-error" data-testid="wizard-evidence-problem">
                경로 확인: {check.problem}
              </p>
            ) : null}
            {check?.ok && !check.runnable ? (
              <p className="case-reason" data-testid="wizard-register-only">
                등록만: {check.reason}
              </p>
            ) : null}
            <EvidenceFields
              draft={draft}
              errors={validateEvidenceDraft(draft, drafts)}
              idPrefix={`${baseId}-${draft.key}`}
              locked={Boolean(saved)}
              showErrors={evidenceAttempted}
              onChange={(nextDraft) =>
                setDrafts((list) => list.map((d) => (d.key === draft.key ? nextDraft : d)))
              }
            />
            <ReasonButton
              data-testid="case-wizard.button.set-drafts"
              aria-label={`증거 ${label} 삭제`}
              reason={
                saved
                  ? "이미 케이스에 저장된 증거입니다"
                  : drafts.length === 1
                    ? "증거가 하나 이상 있어야 합니다"
                    : undefined
              }
              onClick={() => setDrafts((list) => list.filter((d) => d.key !== draft.key))}
            >
              삭제
            </ReasonButton>
          </fieldset>
        );
      })}
      <button
        type="button"
        className="button"
        data-testid="wizard-add-evidence"
        onClick={() => setDrafts((list) => [...list, newEvidenceDraft(list)])}
      >
        증거 추가
      </button>
      {evidenceAttempted && evidenceReason ? <p className="case-error">{evidenceReason}</p> : null}
      {checking ? <p aria-busy="true">증거 경로를 확인하는 중…</p> : null}
    </section>
  );
}
