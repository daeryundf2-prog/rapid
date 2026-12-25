/**
 * Compare table of a run's searches: rows each search has, rows only it has, rows it shares with
 * every other search, and where its rows are (forensic domain). Every number opens those rows in
 * the grid below.
 */

import { Icon } from "../../icons";
import { formatCount } from "../grid/gridUtils";
import { type SearchCountState, useSearchCounts } from "./counts";
import { domainLabel } from "./domainLabel";
import { onlyQuery, type SearchCombine } from "./queryModel";

/** Searches compared at once: the pair counts grow with the square. */
export const COMPARE_MAX = 8;
/** Domain columns shown, largest first. */
const DOMAIN_COLUMNS = 6;

interface SearchCompareProps {
  id: string;
  runId: string;
  searches: readonly string[];
  /** Count of each search, in the same order (shared with the chips). */
  totals: readonly (SearchCountState | undefined)[];
  /** Index query of a selection under the current search options. */
  indexQuery: (searches: readonly string[], combine: SearchCombine) => string;
  hideHashLists: readonly string[];
  searchText: (search: string) => string;
  /** Show a selection in the grid. */
  onShow: (searches: readonly string[], combine: SearchCombine) => void;
}

function CountCell({
  state,
  label,
  onOpen,
}: {
  state: SearchCountState | undefined;
  /** What the number counts ("급여대장 그리고 비자금"). */
  label: string;
  onOpen: () => void;
}) {
  const result = state?.result;
  if (!result) {
    return state?.counting ? (
      <td>
        <Icon name="spinner" size={12} label={`${label} 세는 중`} />
      </td>
    ) : (
      <td title="검색 색인이 없거나 요청이 실패해 세지 못했습니다">-</td>
    );
  }
  if (result.count === null) return <td title={result.error ?? "시간 안에 세지 못했습니다"}>-</td>;
  // WHY: an inexact 0 left evidence unchecked: it is a lower bound, not "none".
  if (result.count === 0) return <td className="search-compare-zero">{result.exact ? "0" : "0+"}</td>;
  return (
    <td>
      <button
        type="button"
        className="search-compare-open num"
        aria-label={`${label} ${formatCount(result.count)}건 보기`}
        onClick={onOpen}
      >
        {formatCount(result.count)}
        {result.exact ? "" : "+"}
      </button>
    </td>
  );
}

/** WHY: the evidence of one domain is unknown until the search is counted, a lower bound when the count stopped early. */
function DomainCell({
  state,
  domain,
  search,
  onOpen,
}: {
  state: SearchCountState | undefined;
  domain: string;
  search: string;
  onOpen: () => void;
}) {
  const result = state?.result;
  if (!result || result.count === null) {
    return <CountCell state={state} label={`${search}, ${domainLabel(domain)}`} onOpen={onOpen} />;
  }
  const count = result.byDomain.find(([id]) => id === domain)?.[1] ?? 0;
  return (
    <CountCell
      state={{ counting: false, result: { ...result, count } }}
      label={`${search}, ${domainLabel(domain)}`}
      onOpen={onOpen}
    />
  );
}

/** Domains the searches hit, largest total first. */
function rankedDomains(totals: readonly (SearchCountState | undefined)[]): string[] {
  const sums = new Map<string, number>();
  for (const total of totals) {
    for (const [domain, count] of total?.result?.byDomain ?? []) {
      sums.set(domain, (sums.get(domain) ?? 0) + count);
    }
  }
  return [...sums].sort((a, b) => b[1] - a[1]).map(([domain]) => domain);
}

export function SearchCompare({
  id,
  runId,
  searches,
  totals,
  indexQuery,
  hideHashLists,
  searchText,
  onShow,
}: SearchCompareProps) {
  const pairs = searches.flatMap((a, i) => searches.slice(i + 1).map((b) => [a, b] as const));
  const onlyTexts = searches.map((search) =>
    onlyQuery(
      search,
      searches.filter((other) => other !== search),
    ),
  );
  const counted = useSearchCounts(
    runId,
    [...onlyTexts.map((text) => indexQuery([text], "any")), ...pairs.map((pair) => indexQuery(pair, "all"))],
    hideHashLists,
  );
  const pairCount = (a: string, b: string) =>
    counted[searches.length + pairs.findIndex((pair) => pair.includes(a) && pair.includes(b))];
  const ranked = rankedDomains(totals);
  const domains = ranked.slice(0, DOMAIN_COLUMNS);
  return (
    <section
      id={id}
      className="table-scroll search-compare"
      aria-label="검색 비교"
      data-testid="search-compare"
    >
      <table className="data-table is-dense">
        <caption className="visually-hidden">
          검색별 전체 건수, 그 검색에만 있는 건수, 다른 검색과 함께 일치하는 건수, 영역별 건수
        </caption>
        <thead>
          <tr>
            <th scope="col" rowSpan={2}>
              검색
            </th>
            <th scope="col" rowSpan={2}>
              전체
            </th>
            <th scope="col" rowSpan={2}>
              이 검색만
            </th>
            <th scope="colgroup" colSpan={searches.length}>
              함께 일치
            </th>
            {domains.length ? (
              <th scope="colgroup" colSpan={domains.length}>
                {ranked.length > domains.length
                  ? `영역별 (${ranked.length}개 중 많은 순 ${domains.length}개)`
                  : "영역별"}
              </th>
            ) : null}
          </tr>
          <tr>
            {searches.map((search) => (
              <th key={search} scope="col" className="search-compare-name" title={searchText(search)}>
                {searchText(search)}
              </th>
            ))}
            {domains.map((domain) => (
              <th key={domain} scope="col">
                {domainLabel(domain)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {searches.map((search, row) => (
            <tr key={search}>
              <th scope="row" className="search-compare-name" title={searchText(search)}>
                {searchText(search)}
              </th>
              <CountCell
                state={totals[row]}
                label={searchText(search)}
                onOpen={() => onShow([search], "any")}
              />
              <CountCell
                state={counted[row]}
                label={`${searchText(search)}에만 있는 행`}
                onOpen={() => onShow([onlyTexts[row] ?? search], "any")}
              />
              {searches.map((other) =>
                other === search ? (
                  <td key={other} className="search-compare-zero" aria-hidden="true">
                    ·
                  </td>
                ) : (
                  <CountCell
                    key={other}
                    state={pairCount(search, other)}
                    label={`${searchText(search)} 그리고 ${searchText(other)}`}
                    onOpen={() => onShow([search, other], "all")}
                  />
                ),
              )}
              {domains.map((domain) => (
                <DomainCell
                  key={domain}
                  state={totals[row]}
                  domain={domain}
                  search={searchText(search)}
                  onOpen={() => onShow([`(${search}) AND in:${domain}`], "any")}
                />
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
