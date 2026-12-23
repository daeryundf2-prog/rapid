import type { ReactNode } from "react";
import { MiddlePath } from "../../../components/MiddlePath";
import { ToneChip } from "../../../components/ToneChip";
import { isRecovered, shownPath } from "../../../state/evidenceView";

/** A path found in a record, already as it is shown, drawn like the 경로 cell. */
export function shownPathCell(shown: string): ReactNode {
  return shown ? <MiddlePath path={shown} whole /> : null;
}

/**
 * 경로 cell (F28): the path inside the evidence with its end kept — the last two folders and the file
 * name with its extension — and the middle elided, so a cell names the file and where it sits even
 * when narrow. `marksDeleted`: another cell of the row already says that the file was deleted.
 */
export function pathCell(path: string | null, marksDeleted = false): ReactNode {
  if (!path) return null;
  const drawn = <MiddlePath path={shownPath(path)} whole />;
  if (marksDeleted || !isRecovered(path)) return drawn;
  return (
    <>
      <ToneChip tone="danger">삭제됨</ToneChip> {drawn}
    </>
  );
}
