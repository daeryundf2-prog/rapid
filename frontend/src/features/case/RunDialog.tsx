import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { createRun } from "../../api/runs";
import { navigate } from "../tree/adapter";
import { BrowsePanel } from "./BrowsePanel";
import { ErrorText } from "./ErrorText";
import { Modal } from "./Modal";
import { messageOf } from "./messageOf";
import { PENDING_REASON, ReasonButton } from "./ReasonButton";
import { RunOptionsFields } from "./RunOptionsFields";
import { RunPlanGroupsField } from "./RunPlanGroupsField";
import { buildRunBody, DEFAULT_RUN_FORM, firstRunFormError, type RunForm, validateRunForm } from "./runForm";
import { OUTPUT_BLOCKED_REASON, useOutputCheck } from "./useOutputCheck";

export function RunDialog({
  initial,
  onClose,
  onNotice,
}: {
  initial?: Partial<RunForm>;
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const formId = useId();
  const [form, setForm] = useState<RunForm>({ ...DEFAULT_RUN_FORM, ...initial });
  const [browsing, setBrowsing] = useState(false);
  const [advanced, setAdvanced] = useState(Boolean(initial?.partitionSector));
  const set = <K extends keyof RunForm>(key: K, value: RunForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  const errors = validateRunForm(form);
  const invalidReason = firstRunFormError(errors);
  const output = useOutputCheck({
    roots: form.root.trim() ? [form.root.trim()] : [],
    outputDir: form.outputDir.trim(),
    mode: form.mode,
    readOnly: form.readOnly,
    overwrite: form.overwrite,
  });
  const blockedReason = output.verdict?.level === "block" ? OUTPUT_BLOCKED_REASON : undefined;

  const start = useMutation({
    mutationFn: async () => ((await output.verify()) ? createRun(buildRunBody(form)) : null),
    onSuccess: (job) => {
      if (!job) return;
      void queryClient.invalidateQueries({ queryKey: ["runs"] });
      onNotice?.("처리 작업을 시작했습니다.");
      navigate({ runId: job.run_id, collection: "intake" });
      onClose();
    },
  });
  /* WHY: a second click while output.verify() waits (up to 20 s) used to send createRun twice:
     two runs over the same evidence, each with its own output folder (default name carries the run id). */
  const submitReason = start.isPending ? PENDING_REASON : (invalidReason ?? blockedReason);

  return (
    <Modal
      title="케이스 없이 바로 처리"
      onClose={onClose}
      wide
      footer={
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            취소
          </button>
          <ReasonButton className="button primary roomy" type="submit" form={formId} reason={submitReason}>
            실행
          </ReasonButton>
        </>
      }
    >
      <form
        id={formId}
        className="case-form"
        onSubmit={(event) => {
          event.preventDefault();
          if (!submitReason) start.mutate();
        }}
      >
        <div className="case-field">
          <label htmlFor="run-root">증거 경로 (이미지 파일이나 폴더)</label>
          <div className="case-actions" style={{ justifyContent: "stretch" }}>
            <input
              id="run-root"
              type="text"
              style={{ flex: 1 }}
              value={form.root}
              aria-invalid={Boolean(errors.root)}
              onChange={(e) => set("root", e.target.value)}
            />
            <button type="button" className="button" onClick={() => setBrowsing((v) => !v)}>
              찾아보기
            </button>
          </div>
          {errors.root && form.root !== "" && <p className="error-text">{errors.root}</p>}
        </div>
        {browsing && (
          <BrowsePanel
            initialPath={form.root}
            onPick={(path) => {
              set("root", path);
              setBrowsing(false);
            }}
          />
        )}

        <RunOptionsFields
          form={form}
          errors={errors}
          onChange={set}
          advanced={advanced}
          onAdvancedChange={setAdvanced}
          output={output.verdict}
        >
          <RunPlanGroupsField
            form={form}
            onChange={(skipGroups) => set("skipGroups", skipGroups)}
            onMemoryResidueChange={(enabled) => set("memoryResidue", enabled)}
          />
        </RunOptionsFields>

        {start.error && <ErrorText>{messageOf(start.error)}</ErrorText>}
      </form>
    </Modal>
  );
}
