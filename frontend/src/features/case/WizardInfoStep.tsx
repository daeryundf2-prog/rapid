import type { CaseWizardState } from "./useCaseWizard";
import { CASE_TYPE_SUGGESTIONS, type CaseInfoForm } from "./wizardModel";

const CASE_FIELDS: Array<{ key: keyof CaseInfoForm; label: string; max: number; hint?: string }> = [
  { key: "name", label: "사건명", max: 200 },
  { key: "caseType", label: "사건 유형", max: 100 },
  { key: "examiner", label: "검사관", max: 200, hint: "메모·태그의 기본 작성자" },
  { key: "requester", label: "의뢰처", max: 200 },
  { key: "organization", label: "소속", max: 200 },
];

/** 1단계 · 사건 정보. */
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
    <section aria-labelledby={titleId} className="wizard-panel" data-testid="wizard-step-info">
      {caseLocked ? (
        <p className="case-reason">케이스가 이미 만들어졌습니다. 사건 정보는 접수 대시보드에서 편집하세요.</p>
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
          <p id={`${baseId}-number-error`} className="case-error">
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
      <div className="case-field">
        <label htmlFor={`${baseId}-description`}>설명</label>
        <textarea
          id={`${baseId}-description`}
          data-testid="case-wizard.textbox.info-description"
          rows={3}
          maxLength={4000}
          value={info.description}
          disabled={caseLocked}
          onChange={(e) => setField("description", e.target.value)}
        />
      </div>
      <div className="case-field">
        <label htmlFor={`${baseId}-root`}>케이스 폴더 (선택)</label>
        <input
          id={`${baseId}-root`}
          data-testid="case-wizard.textbox.info-case-root"
          type="text"
          value={info.caseRoot}
          maxLength={1024}
          disabled={caseLocked}
          aria-invalid={Boolean(infoErrors.caseRoot)}
          aria-describedby={`${baseId}-root-hint`}
          onChange={(e) => setField("caseRoot", e.target.value)}
        />
        <p id={`${baseId}-root-hint`} className={infoErrors.caseRoot ? "case-error" : "case-reason"}>
          {infoErrors.caseRoot ??
            "지정하면 처리 작업 출력이 이 폴더 아래 증거 번호별로 만들어집니다. 비우면 증거가 있는 폴더(E01 파일의 폴더, 폴더 증거는 그 상위 폴더)에 rapidtriage-case-<사건 번호> 폴더를 만들고 그 안에 둡니다 (그 위치에 쓸 수 있어야 합니다)."}
        </p>
      </div>
    </section>
  );
}
