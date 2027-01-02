import type { ReactNode } from "react";
import { ErrorText } from "./ErrorText";
import { FolderInput } from "./FolderInput";
import { RunKeywordsField } from "./RunKeywordsField";
import { INPUT_KINDS, RUN_MODES, type RunForm, type RunFormErrors } from "./runForm";
import type { OutputVerdict } from "./useOutputCheck";

export function RunOptionsFields({
  form,
  errors,
  onChange,
  advanced,
  onAdvancedChange,
  idPrefix = "run",
  output,
  children,
}: {
  form: RunForm;
  errors: RunFormErrors;
  onChange: <K extends keyof RunForm>(key: K, value: RunForm[K]) => void;
  advanced: boolean;
  onAdvancedChange: (open: boolean) => void;
  idPrefix?: string;
  output?: OutputVerdict;
  children?: ReactNode;
}) {
  const id = (name: string) => `${idPrefix}-${name}`;
  return (
    <>
      <div className="case-field">
        <label htmlFor={id("mode")}>모드</label>
        <select id={id("mode")} value={form.mode} onChange={(e) => onChange("mode", e.target.value)}>
          {RUN_MODES.map((m) => (
            <option key={m.id} value={m.id}>
              {m.label}
            </option>
          ))}
        </select>
      </div>
      <RunKeywordsField key={form.mode} form={form} onChange={onChange} idPrefix={idPrefix} />

      <div className="case-field">
        <label htmlFor={id("output-dir")}>출력 폴더 (비우면 자동)</label>
        <FolderInput
          name="출력 폴더"
          id={id("output-dir")}
          value={form.outputDir}
          aria-invalid={output?.level === "block"}
          aria-describedby={output ? id("output-check") : undefined}
          onChange={(path) => onChange("outputDir", path)}
        />
        {output?.level === "block" ? (
          <ErrorText key={output.message} id={id("output-check")}>
            {output.message}
          </ErrorText>
        ) : output ? (
          <p id={id("output-check")} className="case-output-check" data-level={output.level}>
            {output.message}
          </p>
        ) : null}
      </div>

      <label htmlFor={id("read-only")}>
        <input
          id={id("read-only")}
          type="checkbox"
          checked={form.readOnly}
          onChange={(e) => onChange("readOnly", e.target.checked)}
        />{" "}
        읽기 전용 (증거 원본 파일을 바꾸지 않음)
      </label>

      <button
        type="button"
        className="button case-more"
        aria-expanded={advanced}
        aria-controls={id("advanced")}
        onClick={() => onAdvancedChange(!advanced)}
      >
        고급 옵션 {advanced ? "접기" : "펼치기"}
      </button>
      {advanced && (
        <fieldset id={id("advanced")} className="case-pairs" aria-label="고급 옵션">
          <div className="case-field">
            <label htmlFor={id("input-kind")}>입력 종류</label>
            <select
              id={id("input-kind")}
              value={form.inputKind}
              onChange={(e) => onChange("inputKind", e.target.value)}
            >
              {INPUT_KINDS.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </select>
          </div>
          <div className="case-field">
            <label htmlFor={id("partition")}>E01 파티션 시작 섹터 (비우면 자동)</label>
            <input
              id={id("partition")}
              type="number"
              min={0}
              value={form.partitionSector}
              onChange={(e) => onChange("partitionSector", e.target.value)}
            />
            {errors.partitionSector && <p className="error-text">{errors.partitionSector}</p>}
          </div>
          <div className="case-field">
            <label htmlFor={id("max-mb")}>최대 추출 크기 (MB, 0 = 제한 없음)</label>
            <input
              id={id("max-mb")}
              type="number"
              min={0}
              value={form.maxExtractMb}
              onChange={(e) => onChange("maxExtractMb", e.target.value)}
            />
            {errors.maxExtractMb && <p className="error-text">{errors.maxExtractMb}</p>}
          </div>
          <div className="case-field">
            <label htmlFor={id("max-files")}>최대 파일 수 (0 = 제한 없음)</label>
            <input
              id={id("max-files")}
              type="number"
              min={0}
              value={form.maxFileCount}
              onChange={(e) => onChange("maxFileCount", e.target.value)}
            />
            {errors.maxFileCount && <p className="error-text">{errors.maxFileCount}</p>}
          </div>
          <div className="case-field is-wide">
            <label htmlFor={id("feeds")}>알려진 정상 해시 목록 경로 (한 줄에 하나)</label>
            <textarea
              id={id("feeds")}
              rows={2}
              value={form.knownGoodFeeds}
              onChange={(e) => onChange("knownGoodFeeds", e.target.value)}
            />
          </div>
          <label htmlFor={id("hide-known-good")}>
            <input
              id={id("hide-known-good")}
              type="checkbox"
              checked={form.hideKnownGood}
              onChange={(e) => onChange("hideKnownGood", e.target.checked)}
            />{" "}
            알려진 정상 항목 숨기기
          </label>
          {errors.hideKnownGood && <p className="error-text">{errors.hideKnownGood}</p>}
          <label htmlFor={id("dry-run")}>
            <input
              id={id("dry-run")}
              type="checkbox"
              checked={form.dryRun}
              onChange={(e) => onChange("dryRun", e.target.checked)}
            />{" "}
            모의 실행 (결과를 쓰지 않음)
          </label>
          <label htmlFor={id("overwrite")}>
            <input
              id={id("overwrite")}
              type="checkbox"
              checked={form.overwrite}
              onChange={(e) => onChange("overwrite", e.target.checked)}
            />{" "}
            기존 출력 덮어쓰기
          </label>
          <label htmlFor={id("extract")}>
            <input
              id={id("extract")}
              type="checkbox"
              checked={form.extract}
              onChange={(e) => onChange("extract", e.target.checked)}
            />{" "}
            파일 추출
          </label>
          <label htmlFor={id("read-image-on-demand")}>
            <input
              id={id("read-image-on-demand")}
              type="checkbox"
              checked={form.readImageOnDemand}
              onChange={(e) => onChange("readImageOnDemand", e.target.checked)}
              aria-describedby={id("read-image-on-demand-note")}
            />{" "}
            이미지의 파일을 꺼내지 않고 처리
          </label>
          <p id={id("read-image-on-demand-note")} className="case-reason">
            NTFS 이미지(E01, raw)에서 디스크를 덜 쓰지만 시간은 조금 더 걸립니다. 처리한 뒤에도 원본 이미지가
            있어야 파일 내용을 볼 수 있습니다.
          </p>
          {errors.extract && <p className="error-text">{errors.extract}</p>}
        </fieldset>
      )}
      <div hidden={!advanced}>{children}</div>
    </>
  );
}
