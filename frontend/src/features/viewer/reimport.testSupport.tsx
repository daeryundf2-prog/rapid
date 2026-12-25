import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { expect, vi } from "vitest";
import { useAppStore } from "../../state/store";
import { ImportDialog } from "../case/ImportDialog";

export const REIMPORTS = ["same-hash import", "changed-hash poll"] as const;

export const importedJob = (hash: string) => ({
  run_id: "run-1",
  status: "completed",
  origin: "imported",
  transition_log_profile: { head_hash: hash },
});

/** The run's results were replaced: imported here (same head hash), or seen by the runs poll (new one). */
export async function replaceRun(
  change: (typeof REIMPORTS)[number],
  wrapper: (props: { children: ReactNode }) => ReactNode,
): Promise<void> {
  if (change === "changed-hash poll") {
    act(() => useAppStore.getState().setRuns([importedJob("second")]));
    return;
  }
  const onClose = vi.fn();
  const dialog = render(<ImportDialog onClose={onClose} />, { wrapper });
  fireEvent.change(screen.getByLabelText("완료된 처리 작업의 출력 폴더"), {
    target: { value: "/synthetic/run" },
  });
  fireEvent.click(screen.getByRole("button", { name: "불러오기" }));
  await waitFor(() => expect(onClose).toHaveBeenCalled());
  dialog.unmount();
}
