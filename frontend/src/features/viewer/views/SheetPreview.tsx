import { fetchDocumentLook } from "../../../api/documentLook";
import { SheetGrid } from "../../views/SheetGrid";
import { useAsync } from "../useAsync";

const EXTENT = { rows: 60, columns: 16 };

/** WHY: evidence: the first sheet as its program shows it, above the text of every sheet; the text stays what is searched and cited. */
export function SheetPreview({ runId, path }: { runId: string; path: string }) {
  const state = useAsync(`sheet|${runId}|${path}`, (signal) =>
    fetchDocumentLook(runId, path, EXTENT, signal),
  );
  if (state.status !== "ok" || state.data.shape !== "sheet") return null;
  const { sheet, note } = state.data;
  return (
    <section className="sheet-preview">
      <SheetGrid look={state.data} label={`${sheet || "표"} 앞부분`} />
      <p className="viewer-note">
        첫 시트의 처음 {EXTENT.rows}줄, {EXTENT.columns}칸을 어림으로 그린 것입니다. 수식은 계산하지 않고
        저장된 값을 보여 줍니다.{note ? ` ${note}.` : ""}
      </p>
    </section>
  );
}
