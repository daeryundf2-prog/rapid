import { useId, useState } from "react";
import { useRuns } from "../../state/hooks";
import { BrowsePanel } from "../case/BrowsePanel";
import type { FieldSpec, FormValue } from "./analysisForm";
import { ChoiceListField } from "./ChoiceListField";
import { useSnapshotChoices } from "./useSnapshotChoices";

/** Folder of a typed file path (the browser lists folders; a file path would 400). */
function parentDir(path: string): string {
  const trimmed = path.trim().replace(/[\\/]+$/, "");
  const cut = Math.max(trimmed.lastIndexOf("\\"), trimmed.lastIndexOf("/"));
  return cut > 0 ? trimmed.slice(0, cut) : trimmed;
}

export const SNAPSHOTS_LOADING = "스냅샷 목록을 불러오는 중…";

interface FieldProps {
  field: FieldSpec;
  value: FormValue | undefined;
  error: string | undefined;
  showError: boolean;
  onChange: (value: FormValue) => void;
  onTouch: () => void;
  runId: string;
}

export function Field({ field, value, error, showError, onChange, onTouch, runId }: FieldProps) {
  const id = useId();
  const helpId = `${id}-help`;
  const errorId = `${id}-error`;
  const visibleError = showError ? error : undefined;
  const describedBy = visibleError ? `${helpId} ${errorId}` : helpId;
  const [browsing, setBrowsing] = useState(false);
  const { runs } = useRuns();
  const snapshots = useSnapshotChoices(runId, field.type === "snapshot");
  const help = (
    <p id={helpId} className="analysis-help">
      {field.help}
    </p>
  );
  const errorLine = visibleError ? (
    <p id={errorId} className="case-error">
      {visibleError}
    </p>
  ) : null;

  if (field.type === "bool") {
    return (
      <div className="case-field analysis-field">
        <label>
          <input
            type="checkbox"
            checked={value === true}
            aria-describedby={describedBy}
            onChange={(event) => onChange(event.target.checked)}
          />{" "}
          {field.label}
        </label>
        {help}
        {errorLine}
      </div>
    );
  }
  if (field.type === "multi" || field.type === "cases") {
    return (
      <ChoiceListField
        field={field}
        value={value}
        onChange={onChange}
        onTouch={onTouch}
        runs={runs}
        runId={runId}
        id={id}
        describedBy={describedBy}
        invalid={Boolean(visibleError)}
        help={help}
        errorLine={errorLine}
      />
    );
  }
  if (field.type === "snapshot") {
    const text = typeof value === "string" ? value : "";
    const known = snapshots.choices.some((c) => c.root === text);
    return (
      <div className="case-field analysis-field">
        <label htmlFor={id}>{field.label}</label>
        <select
          data-testid="field.combobox.id"
          id={id}
          value={text}
          aria-describedby={describedBy}
          aria-invalid={Boolean(visibleError)}
          aria-busy={snapshots.loading || undefined}
          onBlur={onTouch}
          onChange={(event) => {
            onTouch();
            onChange(event.target.value);
          }}
        >
          <option value="">{snapshots.loading ? SNAPSHOTS_LOADING : "스냅샷 선택"}</option>
          {text && !known ? <option value={text}>{text}</option> : null}
          {snapshots.choices.map((choice) => (
            <option key={choice.root} value={choice.root}>
              {choice.root}
              {choice.score ? ` (점수 ${choice.score})` : ""}
            </option>
          ))}
        </select>
        {snapshots.loading ? (
          <p className="analysis-help" data-testid="snapshot-loading">
            {SNAPSHOTS_LOADING}
          </p>
        ) : snapshots.error && !snapshots.choices.length ? (
          <p className="case-error" data-testid="snapshot-error">
            스냅샷 목록을 불러오지 못했습니다: {snapshots.error.message}
          </p>
        ) : !snapshots.discover ? (
          <p className="analysis-help">완료된 볼륨 섀도우 탐색이 없습니다. 먼저 탐색을 실행하세요.</p>
        ) : null}
        {help}
        {errorLine}
      </div>
    );
  }
  if (field.type === "choice") {
    const current = typeof value === "string" ? value : "";
    return (
      <div className="case-field analysis-field">
        <label htmlFor={id}>{field.label}</label>
        <select
          data-testid="field.combobox.id-2"
          id={id}
          value={current}
          aria-describedby={describedBy}
          aria-invalid={Boolean(visibleError)}
          onChange={(event) => {
            onTouch();
            onChange(event.target.value);
          }}
        >
          <option value="">{field.autoLabel}</option>
          {field.choices.map((choice) => (
            <option key={choice.id} value={choice.id}>
              {choice.label}
            </option>
          ))}
        </select>
        {help}
        {errorLine}
      </div>
    );
  }
  const text = typeof value === "string" ? value : "";
  if (field.type === "int") {
    // Numbers (review #4): a 120px field with its unit after it, not a full-width text box.
    return (
      <div className="case-field analysis-field">
        <label htmlFor={id}>{field.label}</label>
        <span className="analysis-number">
          <input
            data-testid="field.textbox.id"
            id={id}
            type="text"
            inputMode="numeric"
            className="analysis-number-input"
            value={text}
            aria-describedby={describedBy}
            aria-invalid={Boolean(visibleError)}
            onBlur={onTouch}
            onChange={(event) => onChange(event.target.value)}
          />
          {field.unit ? (
            <span className="analysis-unit" aria-hidden="true">
              {field.unit}
            </span>
          ) : null}
        </span>
        {help}
        {errorLine}
      </div>
    );
  }
  return (
    <div className="case-field analysis-field">
      <label htmlFor={id}>{field.label}</label>
      <div className="analysis-input-row">
        <input
          data-testid="field.textbox.id-2"
          id={id}
          type="text"
          style={{ flex: 1 }}
          value={text}
          placeholder={field.type === "text" ? field.placeholder : undefined}
          aria-describedby={describedBy}
          aria-invalid={Boolean(visibleError)}
          onBlur={onTouch}
          onChange={(event) => onChange(event.target.value)}
        />
        {field.type === "path" ? (
          <button
            type="button"
            className="button"
            aria-expanded={browsing}
            onClick={() => setBrowsing((open) => !open)}
          >
            찾아보기
          </button>
        ) : null}
      </div>
      {field.type === "path" && browsing ? (
        <BrowsePanel
          initialPath={field.pick === "file" ? parentDir(text) : text}
          directoriesOnly={field.pick !== "file"}
          filesOnly={field.pick === "file"}
          // Start at (and stay under) the run's allowed roots, not the server user's home.
          scope={{ name: field.roots === "output" ? "analysis-output" : "analysis-input", runId }}
          onPick={(path) => {
            onTouch();
            onChange(path);
            setBrowsing(false);
          }}
        />
      ) : null}
      {help}
      {errorLine}
    </div>
  );
}
