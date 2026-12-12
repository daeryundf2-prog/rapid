import type { ReactNode } from "react";
import { MiddlePath } from "../../../components/MiddlePath";
import { currentRun } from "../../../state/slices/runs";
import { useAppStore } from "../../../state/store";
import { evidencePath } from "../../../utils/pathDisplay";

/**
 * 경로 cell (F28): the whole path with its end kept — the last two folders and the file name with
 * its extension — and the middle elided, so a cell names the file and where it sits even when
 * narrow. The cell's value / tooltip / filter text stay the full path.
 */
export function pathCell(path: string | null): ReactNode {
  if (!path) return null;
  const root = currentRun(useAppStore.getState())?.request?.root;
  return <MiddlePath path={path} display={evidencePath(path, root)} whole />;
}
