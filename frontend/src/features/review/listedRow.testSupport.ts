import type { GridRow } from "../../contracts/collection";
import { useAppStore } from "../../state/store";
import { registerRowSource } from "./rowSource";

/** WHY: only a list gives an evidence row to judge. This one highlights `row`, with the same row in the viewer; `show` moves both to another row. */
export function listRow(row: GridRow, runId = "r1") {
  let current = row;
  const publish = () =>
    useAppStore
      .getState()
      .setViewerTarget({ ref: current.ref, runId, sourcePath: current.sourcePath }, { row: current });
  const off = registerRowSource({
    getSelectedRows: () => [],
    getFocusedRow: () => current,
    patchRows: (keys, patch) => {
      const before = current;
      if (!keys.includes(current.rowKey)) return () => {};
      current = patch(current);
      publish();
      return () => {
        current = before;
        publish();
      };
    },
  });
  publish();
  return {
    off,
    row: () => current,
    show: (next: GridRow) => {
      current = next;
      publish();
    },
  };
}
