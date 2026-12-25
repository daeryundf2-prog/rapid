import type { GridRow } from "../../../../contracts/collection";
import { serializeRoute } from "../../../../router";
import {
  type CrossCaseOccurrence,
  caseHref,
  caseLabel,
  crossCaseOccurrences,
  crossCaseRunIds,
  occurrenceRoute,
} from "../../../analysis/crossCase";
import { artifactTypeLabel } from "../../../filters/typeLabels";
import { isRecord } from "../../fieldSheets";

function occurrenceText(hit: CrossCaseOccurrence): string {
  if (!hit.storedValue) return hit.path ?? hit.citationId ?? hit.caseScope ?? "위치";
  const record = hit.recordType ? (artifactTypeLabel(hit.recordType) ?? hit.recordType) : "기록";
  const value = hit.masked ? "가려서 저장된 값(SHA-256이 같음)" : hit.storedValue;
  return `${record}: ${value}`;
}

/** Cross-case result row: every case (run) the indicator occurs in, each a link to open it there. */
export function CrossCaseSection({ row, runId }: { row: GridRow | null; runId: string }) {
  if (row?.ref.collection !== "analysis" || row.fields.kind !== "cross-case") return null;
  const details = isRecord(row.fields.details) ? row.fields.details : {};
  const occurrences = crossCaseOccurrences(details);
  const indicator = typeof details.indicator === "string" ? details.indicator : null;
  const meaning = typeof details.meaning === "string" ? details.meaning : null;
  const others = crossCaseRunIds(details).filter((id) => meaning !== null || id !== runId);
  const total = typeof details.occurrence_count === "number" ? details.occurrence_count : occurrences.length;
  return (
    <section aria-labelledby="viewer-crosscase-title" data-testid="cross-case-links">
      <h3 className="viewer-subtitle" id="viewer-crosscase-title">
        {meaning ? "같은 값이 있는 기록" : "다른 케이스"}
      </h3>
      {meaning ? <p className="meta-hint">{meaning}</p> : null}
      {others.length === 0 ? (
        <p className="meta-hint">다른 케이스의 위치 정보가 없습니다.</p>
      ) : (
        <ul className="meta-case-links">
          {others.map((id) => {
            const hits = occurrences.filter((o) => o.runId === id);
            const scopes = new Set(hits.map((hit) => hit.caseScope));
            return (
              <li key={id}>
                <a href={caseHref(details, id)} className="meta-link">
                  {caseLabel(id)} 열기
                </a>
                {id === runId ? <span className="meta-hint"> 현재 케이스</span> : null}
                {hits.length ? (
                  <ul>
                    {hits.map((hit, index) => (
                      // biome-ignore lint/suspicious/noArrayIndexKey: occurrences have no id; order is stable
                      <li key={index}>
                        <a
                          href={serializeRoute(occurrenceRoute(hit, indicator))}
                          className="meta-link mono viewer-break"
                        >
                          {occurrenceText(hit)}
                        </a>
                        {hit.evidence ? <span className="meta-hint"> · 증거 {hit.evidence}</span> : null}
                        {hit.caseScope && scopes.size > 1 ? (
                          <span className="meta-hint"> · 범위 {hit.caseScope}</span>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      {meaning && total > occurrences.length ? (
        <p className="meta-hint">
          기록 {total.toLocaleString("ko-KR")}건 가운데 {occurrences.length.toLocaleString("ko-KR")}건만
          보입니다.
        </p>
      ) : null}
    </section>
  );
}
