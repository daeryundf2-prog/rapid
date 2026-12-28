import { create } from "zustand";
import { announce } from "../../a11y";
import { pushToast } from "../../components/toastStore";
import type { RunForm } from "./runForm";

export type CaseDialogName =
  | "run"
  | "import"
  | "picker"
  | "report"
  | "delete"
  // Case intake (AXIOM adoption E1).
  | "create"
  | "link"
  | "case-edit"
  | "case-remove"
  | "evidence-add"
  | "run-add"
  | "problems"
  | "hash-lists";

/** What a case-intake dialog acts on (case / evidence / run problems reason). */
export interface CaseDialogTarget {
  caseId?: string;
  evidenceCitationId?: string;
  runId?: string;
  reasonId?: string;
  reasonLabel?: string;
  /** Options a new processing job starts with, such as the partition of an image. */
  form?: Partial<RunForm>;
}

interface CaseDialogState {
  open: CaseDialogName | null;
  /** run id the delete confirmation applies to. */
  deleteRunId: string | null;
  target: CaseDialogTarget;
  openDialog: (name: CaseDialogName, target?: CaseDialogTarget) => void;
  confirmDelete: (runId: string) => void;
  close: () => void;
  setNotice: (message: string, assertive?: boolean) => void;
}

export const useCaseDialogs = create<CaseDialogState>((set) => ({
  open: null,
  deleteRunId: null,
  target: {},
  openDialog: (name, target = {}) => set({ open: name, target }),
  confirmDelete: (runId) => set({ open: "delete", deleteRunId: runId }),
  close: () => set({ open: null, deleteRunId: null, target: {} }),
  setNotice: (notice, assertive = false) => {
    pushToast(notice, assertive ? "error" : "info");
    announce(notice, { politeness: assertive ? "assertive" : "polite" });
  },
}));
