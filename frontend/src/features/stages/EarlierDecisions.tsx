import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { announce } from "../../a11y/announcer";
import {
  answerEarlierDecision,
  type EarlierDecision,
  type EarlierDecisionList,
  getEarlierDecisions,
} from "../../api/caseDb";
import type { RowRef } from "../../contracts/rowRef";
import { type Route, serializeRoute } from "../../router";
import { citedPath } from "../../state/evidenceView";
import { REVIEW_LABELS } from "../grid/columns/common";
import { formatCount } from "../grid/gridUtils";
import { invalidateReviewQueries } from "../grid/reviewMap";
import { errorText } from "../viewer/useAsync";
import { ErrorState } from "../views/ViewState";

const SHOWN = 200;
const SOURCES = { mark: "판정", memo: "분석 메모", bookmark: "북마크", original: "재분석 전 판정" };

function rowHref(runId: string, row: NonNullable<EarlierDecision["row_now"]>): string {
  const collection = row.collection as Route["collection"];
  const kind = row.kind ? { kind: row.kind } : {};
  return serializeRoute({
    runId,
    collection,
    ...kind,
    row: { collection, locator: row.locator, ...kind } as RowRef,
  });
}

/** WHY: evidence: the list after one answer; the server looks for the present rows of all the evidence on every request. */
function without(list: EarlierDecisionList, answered: EarlierDecision): EarlierDecisionList {
  return {
    ...list,
    total: list.total - 1,
    in_report: list.in_report - (answered.include_in_report ? 1 : 0),
    by_reason: list.by_reason
      .map((item) => (item.reason === answered.reason ? { ...item, count: item.count - 1 } : item))
      .filter((item) => item.count > 0),
    entries: list.entries.filter((entry) => entry.id !== answered.id),
  };
}

/** WHY: evidence: a decision on earlier results is not proven to be on the present evidence, so only the examiner attaches it. */
export function EarlierDecisions({ runId }: { runId: string }) {
  const client = useQueryClient();
  const queryKey = ["earlier-decisions", runId];
  const [shown, setShown] = useState(SHOWN);
  const list = useQuery({
    queryKey,
    queryFn: ({ signal }) => getEarlierDecisions(runId, signal),
    retry: false,
  });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ text: string; error: boolean } | null>(null);
  if (list.isError) {
    return (
      <ErrorState
        message={`다시 확인할 이전 판정을 불러오지 못했습니다. ${errorText(list.error)}`}
        onRetry={() => void list.refetch()}
      />
    );
  }
  const found = list.data;
  if (!found || (found.total === 0 && !message)) return null;

  const answer = async (entry: EarlierDecision, kind: "confirm" | "set-aside") => {
    setBusy(true);
    try {
      const result = await answerEarlierDecision(runId, kind, entry.id, found.outputs_id);
      const refused = result.refused[0]?.reason;
      if (!refused) client.setQueryData(queryKey, without(found, entry));
      const text =
        refused ??
        (kind === "confirm"
          ? "지금 행에 같은 판정을 붙였습니다."
          : "목록에서 뺐습니다. 기록은 남아 있습니다.");
      setMessage({ text, error: Boolean(refused) });
      announce(text, refused ? { politeness: "assertive" } : undefined);
    } catch (error) {
      const text = `저장하지 못했습니다. ${errorText(error)}`;
      setMessage({ text, error: true });
      announce(text, { politeness: "assertive" });
    } finally {
      setBusy(false);
      await invalidateReviewQueries(client, runId);
    }
  };

  return (
    <section
      className="stage-section"
      aria-labelledby="earlier-decisions-title"
      data-testid="earlier-decisions"
    >
      <h2 id="earlier-decisions-title">다시 확인할 이전 판정 {formatCount(found.total)}건</h2>
      <p className="analysis-desc">
        지금 결과가 같은 증거에서 나왔다는 것이 확인되지 않아 자동으로 붙이지 않았고, 보고서에도 넣지
        않습니다. 지금 행을 열어 내용을 확인한 뒤 붙이세요.
      </p>
      <ul className="analysis-desc">
        {found.by_reason.map(({ reason, count }) => (
          <li key={reason}>
            {reason}: {formatCount(count)}건
          </li>
        ))}
      </ul>
      {message ? (
        <p className={`report-check-message${message.error ? " error-text" : ""}`}>{message.text}</p>
      ) : null}
      {found.entries.length > 0 ? (
        <table className="data-table report-preview" aria-labelledby="earlier-decisions-title">
          <thead>
            <tr>
              <th scope="col">판정</th>
              <th scope="col">대상</th>
              <th scope="col">메모</th>
              <th scope="col">이유</th>
              <th scope="col">지금 행</th>
            </tr>
          </thead>
          <tbody>
            {found.entries.slice(0, shown).map((entry) => (
              <tr key={entry.id}>
                <td data-label="판정">
                  {REVIEW_LABELS[entry.status as keyof typeof REVIEW_LABELS] ?? "판정 없음"} (
                  {SOURCES[entry.source]}
                  {entry.include_in_report ? ", 보고서 포함" : ""})
                </td>
                <td data-label="대상">
                  <div>
                    <div className="report-preview-target">{entry.title || "이름 없음"}</div>
                    <div className="report-preview-path">
                      {entry.path ? citedPath(entry.path) : "경로 없음"}
                    </div>
                  </div>
                </td>
                <td data-label="메모">
                  {[entry.note, ...(entry.memos ?? [])].filter(Boolean).join(" / ") || "메모 없음"}
                </td>
                <td data-label="이유">{entry.reason}</td>
                <td data-label="지금 행">
                  <span className="report-check-actions">
                    {entry.row_now ? (
                      <>
                        <a className="report-check-link" href={rowHref(runId, entry.row_now)}>
                          지금 행 열기
                        </a>
                        <button
                          type="button"
                          className="button"
                          disabled={busy}
                          onClick={() => void answer(entry, "confirm")}
                        >
                          확인했음, 지금 행에 붙이기
                        </button>
                      </>
                    ) : (
                      <span className="report-check-help">{entry.why_no_row}</span>
                    )}
                    {entry.source === "original" ? null : (
                      <button
                        type="button"
                        className="button"
                        disabled={busy}
                        onClick={() => void answer(entry, "set-aside")}
                      >
                        붙이지 않고 목록에서 빼기
                      </button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      {found.entries.length > shown ? (
        <button type="button" className="button" onClick={() => setShown(shown + SHOWN)}>
          다음 {formatCount(Math.min(SHOWN, found.entries.length - shown))}건 더 보기
        </button>
      ) : null}
    </section>
  );
}
