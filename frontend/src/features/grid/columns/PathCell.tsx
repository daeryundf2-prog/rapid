import type { ReactNode } from "react";
import { MiddlePath } from "../../../components/MiddlePath";
import { shownPath } from "../../../state/evidenceView";

/**
 * 경로 cell (F28): the path inside the evidence with its end kept — the last two folders and the file
 * name with its extension — and the middle elided, so a cell names the file and where it sits even
 * when narrow.
 */
export function pathCell(path: string | null): ReactNode {
  return path ? <MiddlePath path={shownPath(path)} whole /> : null;
}
