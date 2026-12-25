/**
 * Run dialog of one analysis kind (plan analysis-workbench-p1 §4): kind-specific form
 * (numbers, toggles, server path picker, snapshot dropdown from discover results, case
 * checkboxes), every field labelled with help text and an inline validation message, the
 * expected scope / caution note, and a submit that says why it cannot run yet.
 */

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useId, useMemo, useState } from "react";
import { announce } from "../../a11y";
import { type AnalysisKind, startAnalysis } from "../../api/analyses";
import { Icon } from "../../icons";
import { useAppStore } from "../../state/store";
import { ErrorText } from "../case/ErrorText";
import { Modal } from "../case/Modal";
import { ReasonButton } from "../case/ReasonButton";
import { Field } from "./AnalysisField";
import {
  ANALYSIS_FIELDS,
  type AnalysisFormState,
  buildAnalysisOptions,
  defaultForm,
  type FormValue,
  firstAnalysisError,
  formLocators,
  validateAnalysisForm,
} from "./analysisForm";
import { openAnalysis, runDisabledReason } from "./commands";
import { KIND_CAUTION, kindLabel, nodeOfKind } from "./kinds";
import { messageOf, pathFieldErrors, serverFieldErrors } from "./serverErrors";
import { analysesQueryKey } from "./store";
import { useSnapshotChoices } from "./useSnapshotChoices";
import "./analysis.css";

export function AnalysisDialog({
  kind,
  runId,
  preset,
  onClose,
}: {
  kind: AnalysisKind;
  runId: string;
  preset?: Record<string, FormValue>;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [form, setForm] = useState<AnalysisFormState>(() => ({
    ...defaultForm(kind, { runId, locators: preset?.locators }),
    ...preset,
  }));
  const [touched, setTouched] = useState<Set<string>>(() => new Set(Object.keys(preset ?? {})));
  const [attempted, setAttempted] = useState(false);
  const errors = useMemo(() => validateAnalysisForm(kind, form, { runId }), [kind, form, runId]);
  const locatorCount = formLocators(form).length;
  const maxItems = Number(typeof form.max_items === "string" ? form.max_items.trim() : "");
  // Server-side validation (422) per field, cleared once that field changes.
  const [serverErrors, setServerErrors] = useState<Record<string, string>>({});
  const blocked = runDisabledReason(kind, { runId });
  const hasSnapshot = ANALYSIS_FIELDS[kind].some((field) => field.type === "snapshot");
  const snapshots = useSnapshotChoices(runId, hasSnapshot);
  // While the job list / discover rows load, "탐색을 먼저 완료하세요" would be premature.
  const submitReason = snapshots.loading
    ? "스냅샷 목록을 불러오는 중입니다"
    : (blocked ?? firstAnalysisError(errors));
  const label = kindLabel(kind);
  const formId = useId();

  const start = useMutation({
    mutationFn: () => startAnalysis(runId, kind, buildAnalysisOptions(kind, form, { runId })),
    onSuccess: (created) => {
      announce(`${label} 분석을 요청했습니다`);
      void queryClient.invalidateQueries({ queryKey: analysesQueryKey(runId) });
      // From the 처리 stage the card shows progress; elsewhere open the results view.
      const store = useAppStore.getState();
      // WHY: evidence scope: The answer can come after another case was opened: its screen stays as it is.
      if (store.route.runId !== null && store.route.runId !== runId) {
        onClose();
        return;
      }
      const node = nodeOfKind(kind)?.id ?? kind;
      if (store.route.collection === "process") store.navigate({ runId, collection: "process", kind: node });
      else if (store.route.collection === "intake" && store.route.runId === runId)
        store.navigate({
          runId,
          collection: "analysis",
          kind: node,
          analysisId: created.analysis_id,
        });
      else openAnalysis(runId, kind, created.analysis_id);
      onClose();
    },
    onError: (error) => setServerErrors({ ...pathFieldErrors(error), ...serverFieldErrors(error) }),
  });

  return (
    <Modal
      title={`${label} 실행`}
      onClose={onClose}
      wide
      footer={
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            취소
          </button>
          <ReasonButton
            className="button primary roomy"
            type="submit"
            form={formId}
            reason={start.isPending ? "요청을 보내는 중입니다" : submitReason}
            data-testid="analysis-submit"
            // A blocked submit still reveals every field's message (pointer and keyboard).
            onMouseDown={() => setAttempted(true)}
            onKeyDown={(event) => {
              if (event.key === "Enter" || event.key === " ") setAttempted(true);
            }}
          >
            {label} 실행
          </ReasonButton>
        </>
      }
    >
      <form
        id={formId}
        className="analysis-form"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          setAttempted(true);
          if (!submitReason && !start.isPending) start.mutate();
        }}
      >
        <div className="analysis-caution" data-testid="analysis-caution">
          <Icon name="alert" className="analysis-caution-icon" />
          <p>
            <strong>예상 범위·주의</strong> {KIND_CAUTION[kind]}
          </p>
        </div>
        {kind === "ocr-batch" ? (
          <p className="analysis-help" data-testid="analysis-target">
            대상:{" "}
            {locatorCount
              ? `선택한 이미지 ${locatorCount.toLocaleString("ko-KR")}장`
              : "처리 작업의 미디어 이미지 전체"}
          </p>
        ) : null}
        {kind === "ocr-batch" && errors.locators ? (
          <p className="case-error" role="alert" data-testid="analysis-target-warning">
            {errors.locators}
          </p>
        ) : kind === "ocr-batch" && locatorCount && maxItems > 0 && maxItems < locatorCount ? (
          <p className="analysis-help" data-testid="analysis-target-warning">
            최대 이미지 수가 선택보다 적어 앞의 {maxItems.toLocaleString("ko-KR")}장만 처리합니다.
          </p>
        ) : null}
        {ANALYSIS_FIELDS[kind].map((field) => (
          <Field
            key={field.key}
            field={field}
            runId={runId}
            value={form[field.key]}
            error={serverErrors[field.key] ?? errors[field.key]}
            showError={Boolean(serverErrors[field.key]) || attempted || touched.has(field.key)}
            onTouch={() => setTouched((prev) => (prev.has(field.key) ? prev : new Set([...prev, field.key])))}
            onChange={(value) => {
              setForm((prev) => ({ ...prev, [field.key]: value }));
              if (serverErrors[field.key]) setServerErrors(({ [field.key]: _gone, ...rest }) => rest);
            }}
          />
        ))}
        {start.error ? <ErrorText>{messageOf(start.error)}</ErrorText> : null}
      </form>
    </Modal>
  );
}
