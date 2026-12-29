import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import {
  addEvidence,
  type CaseEvidence,
  checkEvidence,
  createCase,
  createCaseRun,
  koCompare,
  listEvidence,
} from "../../api/cases";
import { ApiError } from "../../api/client";
import { setReviewer, useReviewerName } from "../review/author";
import { navigate } from "../tree/adapter";
import { messageOf } from "./messageOf";
import { PENDING_REASON } from "./ReasonButton";
import { NO_APPLIED_RUN_PLAN } from "./RunPlanGroupsField";
import { caseRunBody, caseRunFormReason, DEFAULT_RUN_FORM, type RunForm, validateRunForm } from "./runForm";
import { OUTPUT_BLOCKED_REASON, useOutputCheck } from "./useOutputCheck";
import {
  type CaseInfoForm,
  caseBody,
  type DraftCheck,
  draftCheckKey,
  EMPTY_CASE_INFO,
  type EvidenceDraft,
  evidenceBody,
  evidenceListReason,
  firstError,
  newEvidenceDraft,
  outputDirReason,
  runnableDrafts,
  samePathText,
  validateCaseInfo,
} from "./wizardModel";

/** Pre-check one draft; a failed check (older server, network) leaves the gate to the server. */
async function checkDraft(draft: EvidenceDraft): Promise<DraftCheck> {
  const key = draftCheckKey(draft);
  try {
    const result = await checkEvidence(draft.path.trim(), draft.sourceType);
    return {
      for: key,
      ok: result.ok,
      problem: result.problem,
      runnable: result.runnable,
      reason: result.run_blocked_reason,
    };
  } catch {
    return { for: key, ok: true, problem: "", runnable: true, reason: "", unverified: true };
  }
}

/**
 * The saved row a 409 on 증거 추가 refers to (a retry after the first response was lost): the row
 * with this path (the server keeps one row per path, so its number is the one citations must use),
 * else null. A row with the same number but another path is a real conflict, not adopted.
 */
export function adoptableEvidence(rows: CaseEvidence[], draft: EvidenceDraft): CaseEvidence | null {
  return rows.find((row) => samePathText(row.path, draft.path)) ?? null;
}

interface Progress {
  caseId: string | null;
  caseNumber: string;
  evidence: Record<string, string>;
  runs: Record<string, string>;
}

export function useCaseWizard({
  onClose,
  onNotice,
}: {
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const [step, setStep] = useState(0);
  const [info, setInfo] = useState<CaseInfoForm>(EMPTY_CASE_INFO);
  const [infoTouched, setInfoTouched] = useState(false);
  const [drafts, setDrafts] = useState<EvidenceDraft[]>(() => [newEvidenceDraft([])]);
  const [evidenceAttempted, setEvidenceAttempted] = useState(false);
  const [runForm, setRunForm] = useState<RunForm>(DEFAULT_RUN_FORM);
  const appliedRunPlan = useRef(NO_APPLIED_RUN_PLAN);
  const [advanced, setAdvanced] = useState(false);
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [checks, setChecks] = useState<Record<string, DraftCheck>>({});
  const [error, setError] = useState("");
  const [progress, setProgress] = useState<Progress>({
    caseId: null,
    caseNumber: "",
    evidence: {},
    runs: {},
  });

  const infoErrors = validateCaseInfo(info);
  const infoReason = firstError(infoErrors);
  const evidenceReason = evidenceListReason(drafts);
  const runErrors = validateRunForm({ ...runForm, root: "-" });
  const runReason = caseRunFormReason(runForm);
  const sortedDrafts = [...drafts].sort((a, b) => koCompare(a.evidenceNumber, b.evidenceNumber));
  // Pre-check results still valid for the draft as it is now (editing type/path makes them stale).
  const freshChecks: Record<string, DraftCheck> = {};
  for (const draft of drafts) {
    const check = checks[draft.key];
    if (check && check.for === draftCheckKey(draft)) freshChecks[draft.key] = check;
  }
  const checkProblem = drafts
    .map((draft) => {
      const check = freshChecks[draft.key];
      return check && !check.ok ? `증거 ${draft.evidenceNumber.trim()}: ${check.problem}` : undefined;
    })
    .find(Boolean);
  const uncheckedReason = drafts.some((draft) => !freshChecks[draft.key])
    ? "증거 경로를 확인하지 않았습니다. 이전 단계에서 다음을 누르세요"
    : undefined;
  const toRun = runnableDrafts(sortedDrafts, freshChecks);
  const registerOnly = sortedDrafts.filter((draft) => freshChecks[draft.key]?.runnable === false);
  const output = useOutputCheck({
    roots: step === 2 ? toRun.map((draft) => draft.path.trim()) : [],
    outputDir: runForm.outputDir.trim() || info.caseRoot.trim(),
    mode: runForm.mode,
    readOnly: runForm.readOnly,
    overwrite: runForm.overwrite,
  });
  const submitReason = busy
    ? PENDING_REASON
    : (infoReason ??
      evidenceReason ??
      uncheckedReason ??
      checkProblem ??
      runReason ??
      outputDirReason(runForm.outputDir, toRun.length) ??
      (output.verdict?.level === "block" ? OUTPUT_BLOCKED_REASON : undefined));

  const setRun = <K extends keyof RunForm>(key: K, value: RunForm[K]) =>
    setRunForm((f) => ({ ...f, [key]: value }));
  const setField = (key: keyof CaseInfoForm, value: string) => setInfo((f) => ({ ...f, [key]: value }));

  const submit = async () => {
    if (submitReason) return;
    setBusy(true);
    setError("");
    const state: Progress = { ...progress, evidence: { ...progress.evidence }, runs: { ...progress.runs } };
    let stage = "출력 폴더 확인";
    try {
      if (!(await output.verify())) return;
      stage = "케이스 만들기";
      if (!state.caseId) {
        const created = await createCase(caseBody(info));
        state.caseId = created.case_id;
        state.caseNumber = created.case_number;
        // WHY: the examiner of the case sets the verdicts too; a name given once is not asked for again at the first mark.
        if (info.examiner.trim() && !useReviewerName.getState().name) setReviewer(info.examiner);
        setProgress({ ...state });
      }
      const caseId = state.caseId as string;
      for (const draft of drafts) {
        if (state.evidence[draft.key]) continue;
        stage = `증거 ${draft.evidenceNumber.trim()} 추가`;
        let saved: CaseEvidence;
        try {
          saved = await addEvidence(caseId, evidenceBody(draft));
        } catch (failure) {
          // A retry after a lost response: the row already exists — adopt it instead of failing forever.
          if (!(failure instanceof ApiError && failure.status === 409)) throw failure;
          const adopted = adoptableEvidence(await listEvidence(caseId), draft);
          if (!adopted) throw failure;
          saved = adopted;
        }
        if (Object.values(state.evidence).includes(saved.citation_id))
          throw new Error("같은 경로의 증거가 이미 있습니다. 증거 경로를 확인하세요.");
        if (saved.evidence_number && saved.evidence_number !== draft.evidenceNumber.trim()) {
          // WHY: Evidence citations use the number of the saved row.
          setDrafts((list) =>
            list.map((d) => (d.key === draft.key ? { ...d, evidenceNumber: saved.evidence_number } : d)),
          );
        }
        state.evidence[draft.key] = saved.citation_id;
        setProgress({ ...state, evidence: { ...state.evidence } });
      }
      for (const draft of toRun) {
        if (state.runs[draft.key]) continue;
        stage = `증거 ${draft.evidenceNumber.trim()} 처리 작업 시작`;
        const result = await createCaseRun(caseId, caseRunBody(runForm, state.evidence[draft.key] as string));
        state.runs[draft.key] = result.run.run_id;
        setProgress({ ...state, runs: { ...state.runs } });
      }
      void queryClient.invalidateQueries({ queryKey: ["runs"] });
      void queryClient.invalidateQueries({ queryKey: ["cases"] });
      const runIds = toRun.map((draft) => state.runs[draft.key]).filter(Boolean) as string[];
      const skipped = registerOnly.map((draft) => draft.evidenceNumber.trim()).join(", ");
      const skippedNote = registerOnly.length
        ? ` 등록만 한 증거 ${registerOnly.length}개(${skipped})는 바로 처리할 수 없는 형식이라 처리 작업을 시작하지 않았습니다.`
        : "";
      onNotice?.(
        runIds.length
          ? `케이스 ${state.caseNumber}를 만들고 처리 작업 ${runIds.length}개를 시작했습니다.${skippedNote}`
          : `케이스 ${state.caseNumber}를 만들었습니다.${skippedNote}`,
      );
      onClose();
      if (runIds[0]) navigate({ runId: runIds[0], collection: "intake" });
    } catch (failure) {
      setError(`${stage} 실패: ${messageOf(failure)}`);
      void queryClient.invalidateQueries({ queryKey: ["cases"] });
    } finally {
      setBusy(false);
    }
  };

  const checkAll = async () => {
    setChecking(true);
    const results: Record<string, DraftCheck> = {};
    for (const draft of drafts) {
      const current = checks[draft.key];
      /* WHY: a failed or register-only result may come from an unplugged drive or a transient read
         of the evidence; only a clean result is reused, the rest are checked again on 다음. */
      const reusable =
        current?.for === draftCheckKey(draft) && current.ok && current.runnable && !current.unverified;
      results[draft.key] = reusable && current ? current : await checkDraft(draft);
    }
    setChecks(results);
    setChecking(false);
    if (Object.values(results).every((result) => result.ok)) setStep(2);
  };

  const showErrors = () => (step === 0 ? setInfoTouched(true) : setEvidenceAttempted(true));

  const next = () => {
    showErrors();
    if (step === 0) {
      if (!infoReason) setStep(1);
    } else if (step === 1) {
      if (!evidenceReason && !checking) void checkAll();
    }
  };
  const nextReason =
    step === 0
      ? infoReason
      : step === 1
        ? (evidenceReason ?? (checking ? "증거 경로를 확인하는 중입니다" : undefined))
        : undefined;

  return {
    step,
    back: () => setStep((s) => s - 1),
    next,
    showErrors,
    nextReason,
    busy,
    checking,
    error,
    submit,
    submitReason,
    info,
    infoErrors,
    infoTouched,
    touchInfo: () => setInfoTouched(true),
    setField,
    caseLocked: Boolean(progress.caseId),
    drafts,
    setDrafts,
    sortedDrafts,
    freshChecks,
    savedEvidence: progress.evidence,
    evidenceAttempted,
    evidenceReason,
    runForm,
    setRun,
    appliedRunPlan,
    runErrors,
    advanced,
    setAdvanced,
    toRun,
    registerOnly,
    output: output.verdict,
  };
}

export type CaseWizardState = ReturnType<typeof useCaseWizard>;
