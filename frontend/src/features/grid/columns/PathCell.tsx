import type { ReactNode } from "react";
import { MiddlePath } from "../../../components/MiddlePath";
import { ToneChip } from "../../../components/ToneChip";
import { isRecovered, shownPath } from "../../../state/evidenceView";

export function shownPathCell(shown: string): ReactNode {
  return shown ? <MiddlePath path={shown} whole /> : null;
}

/** WHY: a narrow cell must still name the evidence file and its folder, so the end of the path is kept (F28). */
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
