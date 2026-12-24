import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { announce } from "../../a11y";
import { getReviewCounts } from "../../api/caseDb";
import { useRunLive } from "../tree/adapter";
import { useTreeCommands } from "../tree/commands";
import { errorText } from "../viewer/useAsync";
import { useCaseLinks, useRunCaseLink } from "./caseLink";
import { registerCaseCommands } from "./commands";
import { useCaseDialogs } from "./dialogs";
import "./case.css";
import { lazyFeature } from "../../components/lazyFeature";

const AddEvidenceDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.AddEvidenceDialog));
const AddRunDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.AddRunDialog));
const CaseEditDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.CaseEditDialog));
const LinkCaseDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.LinkCaseDialog));
const ProblemsDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.ProblemsDialog));
const CasePicker = lazyFeature(() => import("./CasePicker").then((m) => m.CasePicker));
const DeleteCaseDialog = lazyFeature(() => import("./CasePicker").then((m) => m.DeleteCaseDialog));
const CaseWizard = lazyFeature(() => import("./CaseWizard").then((m) => m.CaseWizard));
const DoctorDialog = lazyFeature(() => import("./DoctorDialog").then((m) => m.DoctorDialog));
const ImportDialog = lazyFeature(() => import("./ImportDialog").then((m) => m.ImportDialog));
const RunDialog = lazyFeature(() => import("./RunDialog").then((m) => m.RunDialog));
const ReportDialog = lazyFeature(() => import("./ReportDialog").then((m) => m.ReportDialog));

/**
 * Mount ONCE inside the shell (S1 Layout): registers every case.* / search.* /
 * export.* / tree.* command and hosts the dialogs and the notice toast.
 * `runId` is the run of the current route (null when no case is open).
 */
export function CaseFeature({ runId }: { runId: string | null }) {
  const live = useRunLive(runId);
  const open = useCaseDialogs((s) => s.open);
  const deleteRunId = useCaseDialogs((s) => s.deleteRunId);
  const target = useCaseDialogs((s) => s.target);
  const close = useCallback(() => {
    const now = useCaseDialogs.getState();
    if (now.open === open && now.target === target && now.deleteRunId === deleteRunId) now.close();
  }, [open, target, deleteRunId]);
  const notice = useCaseDialogs((s) => s.notice);
  const setNotice = useCaseDialogs((s) => s.setNotice);

  const review = useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId as string),
    enabled: Boolean(runId),
    retry: false,
  });
  const reportCandidates = review.data?.report_candidates;
  const reportMaxItems = review.data?.report_max_items;
  const reportCountsError = review.isError ? errorText(review.error) : undefined;

  // Case / evidence of the open run (commands' disabled reasons, citation prefix).
  useRunCaseLink(runId);
  const link = useCaseLinks((s) => (runId ? s.byRun[runId] : null));
  // Re-registering publishes a new command snapshot, so case.link/edit/… re-read the link.
  // biome-ignore lint/correctness/useExhaustiveDependencies: `link` only triggers the re-register
  useEffect(
    () => registerCaseCommands({ reportCandidates, reportMaxItems, reportCountsError }),
    [reportCandidates, reportMaxItems, reportCountsError, link],
  );
  useTreeCommands(runId);

  useEffect(() => {
    if (!notice) return;
    announce(notice, { politeness: useCaseDialogs.getState().noticeAssertive ? "assertive" : "polite" });
    const timer = window.setTimeout(() => setNotice(""), 6000);
    return () => window.clearTimeout(timer);
  }, [notice, setNotice]);

  return (
    <>
      {open === "run" && <RunDialog runIsActive={live.anyActive} onClose={close} onNotice={setNotice} />}
      {open === "import" && (
        <ImportDialog runIsActive={live.anyActive} onClose={close} onNotice={setNotice} />
      )}
      {open === "picker" && <CasePicker currentRunId={runId} onClose={close} />}
      {open === "doctor" && <DoctorDialog onClose={close} />}
      {open === "report" && (
        <ReportDialog
          key={runId}
          runId={runId}
          runIsActive={live.active}
          onClose={close}
          onNotice={setNotice}
        />
      )}
      {open === "create" && <CaseWizard runIsActive={live.anyActive} onClose={close} onNotice={setNotice} />}
      {open === "link" && (target.runId ?? runId) && (
        <LinkCaseDialog runId={(target.runId ?? runId) as string} onClose={close} onNotice={setNotice} />
      )}
      {open === "case-edit" && target.caseId && (
        <CaseEditDialog caseId={target.caseId} onClose={close} onNotice={setNotice} />
      )}
      {open === "evidence-add" && target.caseId && (
        <AddEvidenceDialog caseId={target.caseId} onClose={close} onNotice={setNotice} />
      )}
      {open === "run-add" && target.caseId && (
        <AddRunDialog
          caseId={target.caseId}
          evidenceCitationId={target.evidenceCitationId}
          runIsActive={live.anyActive}
          onClose={close}
          onNotice={setNotice}
        />
      )}
      {open === "problems" && target.runId && target.reasonId && (
        <ProblemsDialog
          runId={target.runId}
          reasonId={target.reasonId}
          reasonLabel={target.reasonLabel ?? target.reasonId}
          onClose={close}
        />
      )}
      {open === "delete" && deleteRunId && (
        <DeleteCaseDialog runId={deleteRunId} currentRunId={runId} onClose={close} onNotice={setNotice} />
      )}
    </>
  );
}
