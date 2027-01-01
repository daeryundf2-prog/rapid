import { useEffect } from "react";
import { useReviewCounts } from "../stages/useReviewCounts";
import { useRunLive } from "../tree/adapter";
import { useTreeCommands } from "../tree/commands";
import { useCaseLinks, useRunCaseLink } from "./caseLink";
import { registerCaseCommands } from "./commands";
import { useCaseDialogs } from "./dialogs";
import { useReplacedRuns } from "./forgetRun";
import "./case.css";
import { lazyFeature } from "../../components/lazyFeature";

const AddEvidenceDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.AddEvidenceDialog));
const AddRunDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.AddRunDialog));
const CaseEditDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.CaseEditDialog));
const LinkCaseDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.LinkCaseDialog));
const ProblemsDialog = lazyFeature(() => import("./CaseDialogs").then((m) => m.ProblemsDialog));
const CasePicker = lazyFeature(() => import("./CasePicker").then((m) => m.CasePicker));
const DeleteCaseDialog = lazyFeature(() => import("./CasePicker").then((m) => m.DeleteCaseDialog));
const RemoveCaseDialog = lazyFeature(() => import("./RemoveCaseDialog").then((m) => m.RemoveCaseDialog));
const ExportCaseDialog = lazyFeature(() => import("./CaseFileDialogs").then((m) => m.ExportCaseDialog));
const ImportCaseFileDialog = lazyFeature(() =>
  import("./CaseFileDialogs").then((m) => m.ImportCaseFileDialog),
);
const PlaceEvidenceDialog = lazyFeature(() => import("./CaseFileDialogs").then((m) => m.PlaceEvidenceDialog));
const CaseWizard = lazyFeature(() => import("./CaseWizard").then((m) => m.CaseWizard));
const ImportDialog = lazyFeature(() => import("./ImportDialog").then((m) => m.ImportDialog));
const RunDialog = lazyFeature(() => import("./RunDialog").then((m) => m.RunDialog));
const ReportDialog = lazyFeature(() => import("./ReportDialog").then((m) => m.ReportDialog));
const HashListsDialog = lazyFeature(() => import("../search/HashListsDialog").then((m) => m.HashListsDialog));

export function CaseFeature({ runId }: { runId: string | null }) {
  const live = useRunLive(runId);
  const open = useCaseDialogs((s) => s.open);
  const deleteRunId = useCaseDialogs((s) => s.deleteRunId);
  const close = useCaseDialogs((s) => s.close);
  const setNotice = useCaseDialogs((s) => s.setNotice);

  const reportCandidates = useReviewCounts(runId).data?.report_candidates;

  // Case / evidence of the open run (commands' disabled reasons, citation prefix).
  useRunCaseLink(runId);
  const link = useCaseLinks((s) => (runId ? s.byRun[runId] : null));
  // Re-registering publishes a new command snapshot, so case.link/edit/… re-read the link.
  // biome-ignore lint/correctness/useExhaustiveDependencies: `link` only triggers the re-register
  useEffect(() => registerCaseCommands({ reportCandidates }), [reportCandidates, link]);
  useTreeCommands(runId);
  useReplacedRuns();
  const target = useCaseDialogs((s) => s.target);

  return (
    <>
      {open === "run" && <RunDialog initial={target.form} onClose={close} onNotice={setNotice} />}
      {open === "import" && <ImportDialog onClose={close} onNotice={setNotice} />}
      {open === "picker" && <CasePicker currentRunId={runId} onClose={close} />}
      {open === "report" && (
        <ReportDialog runId={runId} runIsActive={live.active} onClose={close} onNotice={setNotice} />
      )}
      {open === "create" && <CaseWizard onClose={close} onNotice={setNotice} />}
      {open === "link" && (target.runId ?? runId) && (
        <LinkCaseDialog runId={(target.runId ?? runId) as string} onClose={close} onNotice={setNotice} />
      )}
      {open === "case-edit" && target.caseId && (
        <CaseEditDialog caseId={target.caseId} onClose={close} onNotice={setNotice} />
      )}
      {open === "case-remove" && target.caseId && (
        <RemoveCaseDialog caseId={target.caseId} onClose={close} onNotice={setNotice} />
      )}
      {open === "case-export" && target.caseId && <ExportCaseDialog caseId={target.caseId} onClose={close} />}
      {open === "case-file-import" && <ImportCaseFileDialog onClose={close} />}
      {open === "evidence-place" && target.caseId && target.evidenceCitationId && (
        <PlaceEvidenceDialog
          caseId={target.caseId}
          citationId={target.evidenceCitationId}
          onClose={close}
          onNotice={setNotice}
        />
      )}
      {open === "evidence-add" && target.caseId && (
        <AddEvidenceDialog caseId={target.caseId} onClose={close} onNotice={setNotice} />
      )}
      {open === "run-add" && target.caseId && (
        <AddRunDialog
          caseId={target.caseId}
          evidenceCitationId={target.evidenceCitationId}
          initial={target.form}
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
      {open === "hash-lists" && <HashListsDialog runId={runId} onClose={close} />}
      {open === "delete" && deleteRunId && (
        <DeleteCaseDialog runId={deleteRunId} currentRunId={runId} onClose={close} onNotice={setNotice} />
      )}
    </>
  );
}
