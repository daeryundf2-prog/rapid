import { FolderInput } from "./FolderInput";
import type { CaseWizardState } from "./useCaseWizard";
import { CASE_TYPE_SUGGESTIONS, type CaseInfoForm } from "./wizardModel";

const CASE_FIELDS: Array<{ key: keyof CaseInfoForm; label: string; max: number; hint?: string }> = [
  { key: "name", label: "사건명", max: 200 },
  { key: "caseType", label: "사건 유형", max: 100 },
  { key: "examiner", label: "분석관", max: 200, hint: "보고서와 메모에 적을 이름" },
  { key: "requester", label: "의뢰처", max: 200 },
  { key: "organization", label: "소속", max: 200 },
];

export function WizardInfoStep({
  baseId,
  titleId,
  wizard,
}: {
  baseId: string;
  titleId: string;
  wizard: CaseWizardState;
}) {
  const { info, infoErrors, infoTouched, touchInfo, setField, caseLocked } = wizard;
  const caseNumberError = infoTouched ? infoErrors.caseNumber : undefined;
  return (
    <section aria-labelledby={titleId} className="case-pairs" data-testid="wizard-step-info">
      {caseLocked ? (
        <p className="case-reason is-wide">
          케이스가 이미 만들어졌습니다. 사건 정보는 접수 대시보드에서 편집하세요.
        </p>
      ) : null}
      <div className="case-field">
        <label htmlFor={`${baseId}-number`}>
          사건 번호 <span aria-hidden="true">*</span>
        </label>
        <input
          id={`${baseId}-number`}
          data-testid="case-wizard.textbox.info-case-number"
          type="text"
          value={info.caseNumber}
          maxLength={100}
          required
          aria-required="true"
          aria-invalid={Boolean(caseNumberError)}
          aria-describedby={caseNumberError ? `${baseId}-number-error` : undefined}
          disabled={caseLocked}
          placeholder="예: 2026-고단-1234"
          onBlur={touchInfo}
          onChange={(e) => setField("caseNumber", e.target.value)}
        />
        {caseNumberError ? (
          <p id={`${baseId}-number-error`} className="error-text">
            {caseNumberError}
          </p>
        ) : null}
      </div>
      {CASE_FIELDS.map((field) => (
        <div className="case-field" key={field.key}>
          <label htmlFor={`${baseId}-${field.key}`}>{field.label}</label>
          <input
            id={`${baseId}-${field.key}`}
            data-testid="case-wizard.textbox.set-field"
            type="text"
            value={info[field.key]}
            maxLength={field.max}
            disabled={caseLocked}
            list={field.key === "caseType" ? `${baseId}-types` : undefined}
            aria-describedby={field.hint ? `${baseId}-${field.key}-hint` : undefined}
            onChange={(e) => setField(field.key, e.target.value)}
          />
          {field.hint ? (
            <p id={`${baseId}-${field.key}-hint`} className="case-reason">
              {field.hint}
            </p>
          ) : null}
        </div>
      ))}
      <datalist id={`${baseId}-types`}>
        {CASE_TYPE_SUGGESTIONS.map((type) => (
          <option key={type} value={type} />
        ))}
      </datalist>
      <div className="case-field is-wide">
        <label htmlFor={`${baseId}-description`}>설명</label>
        <textarea
          id={`${baseId}-description`}
          data-testid="case-wizard.textbox.info-description"
          rows={2}
          maxLength={4000}
          value={info.description}
          disabled={caseLocked}
          onChange={(e) => setField("description", e.target.value)}
        />
      </div>
      <div className="case-field is-wide">
        <label htmlFor={`${baseId}-root`}>케이스 폴더 (선택)</label>
        <FolderInput
          name="케이스 폴더"
          id={`${baseId}-root`}
          data-testid="case-wizard.textbox.info-case-root"
          value={info.caseRoot}
          maxLength={1024}
          disabled={caseLocked}
          aria-invalid={Boolean(infoErrors.caseRoot)}
          aria-describedby={`${baseId}-root-hint`}
          onChange={(path) => setField("caseRoot", path)}
        />
        <p id={`${baseId}-root-hint`} className={infoErrors.caseRoot ? "error-text" : "case-reason"}>
          {infoErrors.caseRoot ??
            "처리 결과를 저장할 폴더입니다. 비우면 내 문서의 RapidTriage 폴더 아래에 rapidtriage-case-<사건 번호> 폴더를 만듭니다."}
        </p>
      </div>
    </section>
  );
}
