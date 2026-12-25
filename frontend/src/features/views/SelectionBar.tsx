/** WHY: the picture view's verdict buttons use the same write path as the keys, so Z takes back what they judged. */

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { announce } from "../../a11y";
import { hiddenSelectionText, runVerdict } from "../../commands/verdict";
import type { GridRow } from "../../contracts/collection";
import type { BatchAction } from "../grid/reviewActions";

const ACTIONS: BatchAction[] = ["relevant", "needs-review", "excluded", "bookmark"];
/** Glossary labels (docs/console-glossary.md). */
const LABELS: Partial<Record<BatchAction, string>> = {
  relevant: "관련 있음",
  "needs-review": "재검토",
  excluded: "제외",
  bookmark: "북마크",
};

export function SelectionBar({
  runId,
  rows,
  hidden,
  onClear,
}: {
  runId: string | null;
  rows: GridRow[];
  hidden: number;
  onClear: () => void;
}) {
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  if (rows.length === 0) return null;

  const run = async (action: BatchAction) => {
    if (!runId || busy) return;
    setBusy(true);
    try {
      const { text } = await runVerdict(queryClient, action, {
        ctx: { runId, selectedRowKeys: rows.map((row) => row.rowKey) },
      });
      setMessage({ text, tone: "info" });
    } catch (error) {
      const text = `${LABELS[action]} 처리에 실패했습니다. ${error instanceof Error ? error.message : String(error)}`;
      setMessage({ text, tone: "error" });
      announce(text, { politeness: "assertive" });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="view-selection-bar" role="toolbar" aria-label="선택 항목 작업">
      <span className="view-selection-count">
        {[`${rows.length.toLocaleString("ko-KR")}개 선택`, hiddenSelectionText(hidden)]
          .filter(Boolean)
          .join(" · ")}
      </span>
      {ACTIONS.map((action) => (
        <button
          key={action}
          type="button"
          className="button"
          disabled={busy || !runId}
          onClick={() => void run(action)}
        >
          {LABELS[action]}
        </button>
      ))}
      <button type="button" className="button ghost" onClick={onClear}>
        선택 해제
      </button>
      {message ? (
        <span className={message.tone === "error" ? "error-text" : "view-message"}>{message.text}</span>
      ) : null}
    </div>
  );
}
