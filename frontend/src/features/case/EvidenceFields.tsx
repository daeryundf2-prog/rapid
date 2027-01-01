/**
 * One evidence item's fields (AXIOM adoption E1): 증거 번호 · 종류 · 경로 (찾아보기) · 표시 이름 ·
 * 해시 검증 토글 (+ 기대 해시). Used by the case wizard (N items) and 증거 추가.
 */

import { useState } from "react";
import { typedPath } from "../../utils/pathText";
import { BrowsePanel } from "./BrowsePanel";
import { EVIDENCE_TYPES, type EvidenceDraft, type EvidenceErrors, evidenceTypeOf } from "./wizardModel";

export function EvidenceFields({
  draft,
  errors,
  onChange,
  idPrefix,
  locked = false,
  showErrors = false,
}: {
  draft: EvidenceDraft;
  errors: EvidenceErrors;
  onChange: (next: EvidenceDraft) => void;
  idPrefix: string;
  /** Already saved to the case: read-only. */
  locked?: boolean;
  /** Show every error (after a submit attempt), not only for touched fields. */
  showErrors?: boolean;
}) {
  const [browsing, setBrowsing] = useState(false);
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const id = (name: string) => `${idPrefix}-${name}`;
  const set = <K extends keyof EvidenceDraft>(key: K, value: EvidenceDraft[K]) =>
    onChange({ ...draft, [key]: value });
  const setPath = (path: string, folder?: boolean) =>
    onChange({ ...draft, path, sourceType: evidenceTypeOf(path, folder) ?? draft.sourceType });
  const shown = (key: keyof EvidenceErrors) => (showErrors || touched[key] ? errors[key] : undefined);
  const touch = (key: string) => setTouched((t) => ({ ...t, [key]: true }));
  const numberError = shown("evidenceNumber");
  const pathError = shown("path");
  const hashError = shown("expectedHash");

  return (
    <div className="case-pairs">
      <div className="case-field">
        <label htmlFor={id("number")}>
          증거 번호 <span aria-hidden="true">*</span>
        </label>
        <input
          id={id("number")}
          type="text"
          value={draft.evidenceNumber}
          maxLength={50}
          required
          aria-required="true"
          aria-invalid={Boolean(numberError)}
          aria-describedby={numberError ? id("number-error") : undefined}
          disabled={locked}
          onBlur={() => touch("evidenceNumber")}
          onChange={(e) => set("evidenceNumber", e.target.value)}
        />
        {numberError ? (
          <p id={id("number-error")} className="error-text">
            {numberError}
          </p>
        ) : null}
      </div>
      <div className="case-field">
        <label htmlFor={id("type")}>증거 종류</label>
        <select
          id={id("type")}
          value={draft.sourceType}
          disabled={locked}
          onChange={(e) => set("sourceType", e.target.value as EvidenceDraft["sourceType"])}
        >
          {EVIDENCE_TYPES.map((type) => (
            <option key={type.id} value={type.id}>
              {type.label}
            </option>
          ))}
        </select>
      </div>
      <div className="case-field is-wide">
        <label htmlFor={id("path")}>
          증거 경로 <span aria-hidden="true">*</span>
        </label>
        <div className="case-actions" style={{ justifyContent: "stretch" }}>
          <input
            id={id("path")}
            type="text"
            style={{ flex: 1 }}
            value={draft.path}
            required
            aria-required="true"
            aria-invalid={Boolean(pathError)}
            aria-describedby={pathError ? id("path-error") : undefined}
            disabled={locked}
            onBlur={() => touch("path")}
            onChange={(e) => setPath(typedPath(e.target.value))}
          />
          {locked ? null : (
            <button
              type="button"
              className="button"
              aria-expanded={browsing}
              aria-label={`증거 ${draft.evidenceNumber || ""} 경로 찾아보기`.replace(/\s+/g, " ")}
              onClick={() => setBrowsing((v) => !v)}
            >
              찾아보기
            </button>
          )}
        </div>
        {pathError ? (
          <p id={id("path-error")} className="error-text">
            {pathError}
          </p>
        ) : null}
      </div>
      {browsing && !locked ? (
        <div className="is-wide">
          <BrowsePanel
            initialPath={draft.path}
            onPick={(path, kind) => {
              setPath(path, kind === "directory" && draft.sourceType !== "mobile");
              setBrowsing(false);
            }}
          />
        </div>
      ) : null}
      <div className="case-field is-wide">
        <label htmlFor={id("name")}>표시 이름 (비우면 파일·폴더 이름)</label>
        <input
          id={id("name")}
          type="text"
          value={draft.displayName}
          maxLength={200}
          disabled={locked}
          onChange={(e) => set("displayName", e.target.value)}
        />
      </div>
      <label className="case-switch is-wide" htmlFor={id("verify-hash")}>
        <input
          id={id("verify-hash")}
          type="checkbox"
          role="switch"
          aria-checked={draft.verifyHash}
          checked={draft.verifyHash}
          disabled={locked}
          onChange={(e) => set("verifyHash", e.target.checked)}
        />{" "}
        해시 계산 (MD5·SHA-1·SHA-256, 이미지나 파일 증거만)
      </label>
      {draft.verifyHash && draft.sourceType === "e01" ? (
        <p className="case-reason is-wide">
          이미지에 저장된 획득 해시와 비교합니다. 처리와 함께 진행하고, 남은 시간은 접수 화면의 증거 목록에
          나옵니다.
        </p>
      ) : null}
      {draft.verifyHash && draft.sourceType !== "e01" ? (
        <div className="case-field is-wide">
          <label htmlFor={id("hash")}>기대 해시 (선택 · 이 파일의 MD5/SHA-1/SHA-256)</label>
          <input
            id={id("hash")}
            type="text"
            className="mono"
            value={draft.expectedHash}
            maxLength={128}
            aria-invalid={Boolean(hashError)}
            aria-describedby={hashError ? id("hash-error") : undefined}
            disabled={locked}
            onBlur={() => touch("expectedHash")}
            onChange={(e) => set("expectedHash", e.target.value)}
          />
          {hashError ? (
            <p id={id("hash-error")} className="error-text">
              {hashError}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
