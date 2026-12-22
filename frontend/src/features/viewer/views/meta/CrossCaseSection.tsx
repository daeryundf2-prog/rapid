import type { GridRow } from "../../../../contracts/collection";
import { serializeRoute } from "../../../../router";
import {
  caseHref,
  caseLabel,
  crossCaseOccurrences,
  crossCaseRunIds,
  occurrenceRoute,
} from "../../../analysis/crossCase";
import { isPlainObject } from "./recordValues";

/** Cross-case result row: every case (run) the indicator occurs in, each a link to open it there. */
export function CrossCaseSection({ row, runId }: { row: GridRow | null; runId: string }) {
  if (row?.ref.collection !== "analysis" || row.fields.kind !== "cross-case") return null;
  const details = isPlainObject(row.fields.details) ? row.fields.details : {};
  const occurrences = crossCaseOccurrences(details);
  const indicator = typeof details.indicator === "string" ? details.indicator : null;
  const others = crossCaseRunIds(details).filter((id) => id !== runId);
  return (
    <section aria-labelledby="viewer-crosscase-title" data-testid="cross-case-links">
      <h3 className="viewer-subtitle" id="viewer-crosscase-title">
        다른 케이스
      </h3>
      {others.length === 0 ? (
        <p className="meta-hint">다른 케이스의 위치 정보가 없습니다.</p>
      ) : (
        <ul className="meta-case-links">
          {others.map((id) => {
            const hits = occurrences.filter((o) => o.runId === id);
            return (
              <li key={id}>
                <a href={caseHref(details, id)} className="meta-link">
                  {caseLabel(id)} 열기
                </a>
                {hits.length ? (
                  <ul>
                    {hits.map((hit, index) => (
                      // biome-ignore lint/suspicious/noArrayIndexKey: occurrences have no id; order is stable
                      <li key={index}>
                        <a
                          href={serializeRoute(occurrenceRoute(hit, indicator))}
                          className="meta-link mono viewer-break"
                        >
                          {hit.path ?? hit.citationId ?? hit.caseScope ?? "위치"}
                        </a>
                        {hit.caseScope ? <span className="meta-hint"> · 범위 {hit.caseScope}</span> : null}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
