// biome-ignore-all lint/a11y/useSemanticElements: ARIA grid of CSS-grid rows (like DataGrid), not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex; only the focused row is focusable by design
/**
 * 통합 보기 pane (axiom-adoption §3.2): one derived table (사람 식별자 · 장치 식별자 · 접근 경로 ·
 * 첨부 · 자격 증명/토큰 · URL 분류) as a keyboard grid — search box, source-kind chips, sort — and
 * the selected value's original rows; a row opens its family grid with that record selected.
 *
 * Keyboard: ↓/J and ↑/K move one value, Home/End jump, Space selects, Enter selects and moves to
 * the original rows (Esc there returns to the value). Every control has a Korean accessible name;
 * results are announced in the app's one polite live region.
 */

import { useEffect, useId, useRef, useState } from "react";
import { CommandButton } from "../../commands/CommandButton";
import { WaitPanel } from "../../components/WaitPanel";
import { ZoneTime } from "../../components/ZoneTime";
import type { Route } from "../../router";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatGridTime, zoneShort } from "../../utils/time";
import { errorText } from "../viewer/useAsync";
import { EmptyNote, ErrorState } from "../views/ViewState";
import { DERIVED_TABLE_IDS, type DerivedSort, type DerivedTableId, isDerivedTable } from "./api";
import { OriginalRows } from "./OriginalRows";
import { useDerivedStore } from "./store";
import {
  DERIVED_COLUMNS,
  DERIVED_TABLE_HINTS,
  DERIVED_TABLE_LABELS,
  kindLabel,
  rowAccessibleName,
  SORT_LABELS,
  sampleRoute,
} from "./tables";
import { useDerivedCursor } from "./useDerivedCursor";
import { useDerivedPages } from "./useDerivedPages";
import "./derived.css";

const SEARCH_DEBOUNCE_MS = 250;
const collator = new Intl.Collator("ko");

function useDebounced(value: string, delay: number): string {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}

/**
 * One pane per (run, table): switching tables remounts it, so the search box, its debounced value
 * and the kind chip never carry the previous table's search into the new table's URL (`q=`).
 */
export function DerivedPane() {
  const { route } = useRoute();
  const table: DerivedTableId = isDerivedTable(route.kind) ? route.kind : "people";
  return <DerivedTablePane key={`${route.runId ?? ""}|${table}`} />;
}

function DerivedTablePane() {
  const { route, navigate, patchRoute } = useRoute();
  const runId = route.runId ?? "";
  const table: DerivedTableId = isDerivedTable(route.kind) ? route.kind : "people";
  const label = DERIVED_TABLE_LABELS[table];
  const { timezone } = useTimezone();
  const headingId = useId();
  const rowsHeadingId = useId();

  const [search, setSearch] = useState(route.q ?? "");
  const q = useDebounced(search.trim(), SEARCH_DEBOUNCE_MS);
  const [kind, setKind] = useState<string | undefined>(undefined);
  const [sort, setSort] = useState<DerivedSort>("count");
  const [focusIdx, setFocusIdx] = useState(0);
  const scrollRef = useRef<HTMLDivElement>(null);
  const gridRef = useRef<HTMLDivElement>(null);
  const rowsPanelRef = useRef<HTMLElement>(null);
  // Enter on a value: focus moves to its original rows once they load.
  const pendingPanelFocus = useRef(false);

  const selected = useDerivedStore((s) => s.selected);
  const select = useDerivedStore((s) => s.select);
  const graphMode = useDerivedStore((s) => s.graphMode);
  const setGraphMode = useDerivedStore((s) => s.setGraphMode);
  const selectedHere = selected && selected.runId === runId && selected.table === table ? selected : null;

  // A new table (or case) mounts a new pane (keyed below), so it starts clean: the new route's
  // search (none from the tabs), no kind chip, count order, first row, no selection. Coming back from
  // an original row to the same table keeps the chosen value (its rows panel reopens).
  // biome-ignore lint/correctness/useExhaustiveDependencies: on mount (table / run) only
  useEffect(() => {
    const current = useDerivedStore.getState().selected;
    if (!current || current.runId !== runId || current.table !== table) select(null);
  }, [table, runId]);

  // `q` rides in the URL (refresh / copied link keep the search) once the debounce settles — never
  // the previous table's search while the box has just been reset.
  const settled = search.trim() === q;
  useEffect(() => {
    if (settled && (route.q ?? "") !== q) patchRoute({ q: q || undefined }, { replace: true });
  }, [settled, q, route.q, patchRoute]);

  const { meta, source, summary, pages, rows, matched, total, loadMore } = useDerivedPages({
    runId,
    table,
    label,
    q,
    kind,
    sort,
  });
  const clampedFocus = rows.length ? Math.min(focusIdx, rows.length - 1) : -1;

  const setFocusRows = useDerivedStore((s) => s.setFocusRows);
  useEffect(() => {
    setFocusRows(() =>
      rowsPanelRef.current
        ?.querySelector<HTMLElement>(
          "button.derived-sample, .derived-graph-node[tabindex='0'], [tabindex='0']",
        )
        ?.focus(),
    );
    return () => setFocusRows(null);
  }, [setFocusRows]);

  // Infinite scroll: the sentinel under the last row asks for the next page.
  const sentinelRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const target = sentinelRef.current;
    if (!target || typeof IntersectionObserver === "undefined") return;
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) loadMore();
    });
    observer.observe(target);
    return () => observer.disconnect();
  }, [loadMore]);

  const chooseRow = (index: number) => {
    const row = rows[index];
    if (!row) return;
    setFocusIdx(index);
    select({ runId, table, row });
  };

  const { virtualizer, virtualItems, onRowKey } = useDerivedCursor({
    rowCount: rows.length,
    clampedFocus,
    setFocusIdx,
    scrollRef,
    gridRef,
    pendingPanelFocus,
    chooseRow,
    loadMore,
  });

  const kindChips = Object.entries(summary?.by_kind ?? {})
    .map(([id, n]) => ({ id, label: kindLabel(id), count: n }))
    .sort((a, b) => collator.compare(a.label, b.label));

  const openOrigin = (target: Route) => {
    if (target.row && selectedHere) {
      useDerivedStore.getState().rememberOrigin(runId, target.row, {
        table,
        normalized: selectedHere.row.normalized,
      });
    }
    navigate(target);
  };

  const columns = DERIVED_COLUMNS[table];
  const headerZone = zoneShort(timezone, new Date());
  // WHY: a timestamp in another zone than the heading's keeps its zone beside it; cut off, it reads an hour wrong.
  const template = columns
    .map((column) => {
      if (!column.zoneInHeader) return column.width;
      const texts = rows.map((row) => column.text(row, timezone));
      if (texts.some((text) => text.includes("현지"))) return "224px";
      return texts.every((text) => !text || text.endsWith(` ${headerZone}`)) ? column.width : "190px";
    })
    .join(" ");

  if (!runId) return null;

  if (meta.isPending) {
    return (
      <section
        className="derived-pane"
        data-testid="derived-pane"
        aria-busy="true"
        aria-labelledby={headingId}
      >
        <h2 id={headingId} className="derived-title">
          통합 보기 · {label}
        </h2>
        <WaitPanel className="derived-hint" label="통합 보기를 불러오는 중…" />
      </section>
    );
  }

  if (meta.isError || !source) {
    const reason = meta.isError ? errorText(meta.error) : (meta.data?.reason ?? "통합 보기 결과가 없습니다.");
    return (
      <section className="derived-pane" data-testid="derived-pane" aria-labelledby={headingId}>
        <h2 id={headingId} className="derived-title">
          통합 보기 · {label}
        </h2>
        <p className="derived-hint">{reason}</p>
        <div className="derived-actions">
          <CommandButton
            testId="derived-table-pane.button.derived-rebuild"
            command="derived.rebuild"
            label="통합 보기 만들기"
            variant="primary"
            showReason
          />
        </div>
      </section>
    );
  }

  return (
    <section className="derived-pane" aria-labelledby={headingId} data-testid="derived-pane">
      <div className="derived-head">
        <h2 id={headingId} className="derived-title">
          통합 보기 · {label}
        </h2>
        <p className="derived-hint">{DERIVED_TABLE_HINTS[table]}</p>
        <nav className="derived-tabs" aria-label="통합 보기 표">
          {DERIVED_TABLE_IDS.map((id) => {
            const entry = meta.data?.tables.find((t) => t.table === id);
            return (
              <button
                key={id}
                type="button"
                className="derived-tab"
                aria-current={id === table ? "page" : undefined}
                onClick={() => navigate({ runId, collection: "derived", kind: id })}
              >
                {DERIVED_TABLE_LABELS[id]}
                <span className="derived-tab-count">{entry ? entry.rows.toLocaleString("ko-KR") : "—"}</span>
              </button>
            );
          })}
        </nav>
        <p className="derived-status">
          {total !== null ? `값 ${total.toLocaleString("ko-KR")}개` : ""}
          {summary ? ` · 출현 ${summary.occurrences.toLocaleString("ko-KR")}건` : ""}
          {matched !== null && (q || kind) ? ` · 조건 일치 ${matched.toLocaleString("ko-KR")}개` : ""}
          {` · 불러온 ${rows.length.toLocaleString("ko-KR")}개`}
          {source.generated_at ? ` · 생성 ${formatGridTime(source.generated_at, timezone)}` : ""}
        </p>
        {source.coverage === "partial" ? (
          <p className="derived-notice" role="note">
            {source.reason ?? "통합 보기가 일부만 계산되었습니다"}
          </p>
        ) : null}
        {summary?.capped ? (
          <p className="derived-notice" role="note">
            {`상한에 도달해 새 값 ${summary.dropped_values.toLocaleString("ko-KR")}개를 더하지 않았습니다(${
              summary.cap_reason === "memory" ? "메모리 상한" : "값 수 상한"
            }). 이미 있는 값의 건수는 끝까지 셌습니다.`}
          </p>
        ) : null}
      </div>
      <div className="derived-toolbar" role="toolbar" aria-label="통합 보기 도구">
        <input
          type="search"
          className="derived-search"
          aria-label="값 검색"
          placeholder="값 검색 (값·정규화 값)"
          value={search}
          maxLength={200}
          onChange={(event) => setSearch(event.target.value)}
        />
        <label className="derived-sort">
          <span>정렬</span>
          <select
            aria-label="정렬"
            value={sort}
            onChange={(event) => setSort(event.target.value as DerivedSort)}
          >
            {(Object.keys(SORT_LABELS) as DerivedSort[]).map((id) => (
              <option key={id} value={id}>
                {SORT_LABELS[id]}
              </option>
            ))}
          </select>
        </label>
        <CommandButton command="derived.copy-citation" label="인용 복사" />
        <div className="segmented derived-mode" role="group" aria-label="값 패널 보기">
          <button type="button" aria-pressed={!graphMode} onClick={() => setGraphMode(false)}>
            원본 행
          </button>
          <button
            type="button"
            aria-pressed={graphMode}
            title="값 → 원본 행 → 그 행의 다른 식별자 값 (2단계)"
            onClick={() => setGraphMode(true)}
          >
            연결 그래프
          </button>
        </div>
        <CommandButton
          testId="derived-table-pane.button.derived-rebuild-2"
          command="derived.rebuild"
          label="다시 만들기"
          variant="ghost"
        />
      </div>
      {kindChips.length > 1 ? (
        <div className="derived-chips" role="group" aria-label="출처 종류 필터">
          <button
            type="button"
            className="derived-chip"
            aria-pressed={!kind}
            onClick={() => setKind(undefined)}
          >
            전체
          </button>
          {kindChips.map((chip) => (
            <button
              key={chip.id}
              type="button"
              className="derived-chip"
              aria-pressed={kind === chip.id}
              aria-label={`${chip.label} ${chip.count.toLocaleString("ko-KR")}건만 보기`}
              onClick={() => setKind(kind === chip.id ? undefined : chip.id)}
            >
              {chip.label}
              <span className="derived-chip-count">{chip.count.toLocaleString("ko-KR")}</span>
            </button>
          ))}
        </div>
      ) : null}
      <div className="derived-body" data-graph={graphMode ? "" : undefined}>
        <div ref={scrollRef} className="derived-grid-wrap">
          <div
            ref={gridRef}
            role="grid"
            className="derived-grid"
            aria-label={`${label} 표`}
            aria-rowcount={(matched ?? rows.length) + 1}
            aria-colcount={columns.length}
            aria-busy={pages.isFetching}
            data-testid="derived-grid"
            style={{ gridTemplateColumns: template }}
          >
            <div role="row" aria-rowindex={1} className="derived-row derived-row-head">
              {columns.map((column) => (
                <div key={column.id} role="columnheader" className="derived-cell derived-head-cell">
                  {column.zoneInHeader
                    ? `${column.header} (${zoneShort(timezone, new Date())})`
                    : column.header}
                </div>
              ))}
            </div>
            <div role="rowgroup" className="derived-grid-body" style={{ height: virtualizer.getTotalSize() }}>
              {virtualItems.map((item) => {
                const index = item.index;
                const row = rows[index];
                if (!row) return null;
                return (
                  <div
                    key={row.normalized}
                    role="row"
                    aria-rowindex={index + 2}
                    aria-selected={selectedHere?.row.normalized === row.normalized}
                    aria-label={rowAccessibleName(table, row, timezone)}
                    tabIndex={index === clampedFocus ? 0 : -1}
                    data-row-index={index}
                    className="derived-row derived-row-virtual"
                    style={{
                      gridTemplateColumns: template,
                      height: item.size,
                      transform: `translateY(${item.start}px)`,
                    }}
                    onClick={() => chooseRow(index)}
                    onFocus={() => setFocusIdx(index)}
                    onKeyDown={(event) => onRowKey(event, index)}
                  >
                    {columns.map((column) => {
                      const text = column.text(row, timezone);
                      return (
                        <div
                          key={column.id}
                          role="gridcell"
                          className={`derived-cell${column.mono ? " derived-mono" : ""}${column.numeric ? " derived-num" : ""}`}
                          title={text}
                        >
                          {text ? (
                            column.zoneInHeader ? (
                              <ZoneTime text={text} zone={zoneShort(timezone, new Date())} />
                            ) : (
                              text
                            )
                          ) : (
                            <span className="grid-cell-empty">—</span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                );
              })}
            </div>
          </div>
          {pages.isPending ? <WaitPanel className="derived-hint" label="값을 불러오는 중…" /> : null}
          {pages.isError ? (
            <ErrorState banner message={errorText(pages.error)} onRetry={() => void pages.refetch()} />
          ) : null}
          {!pages.isPending && !pages.isError && rows.length === 0 ? (
            <EmptyNote text={q || kind ? "조건에 맞는 값이 없습니다." : "이 표에는 값이 없습니다."} />
          ) : null}
          <div ref={sentinelRef} className="derived-sentinel" aria-hidden="true" />
          {pages.hasNextPage ? (
            <div className="derived-actions">
              <CommandButton command="derived.load-more" label="값 더 불러오기" />
            </div>
          ) : null}
        </div>
        <OriginalRows
          panelRef={rowsPanelRef}
          headingId={rowsHeadingId}
          runId={runId}
          table={table}
          row={selectedHere?.row ?? null}
          timezone={timezone}
          pendingFocus={pendingPanelFocus}
          onBack={() =>
            gridRef.current?.querySelector<HTMLElement>(`[data-row-index="${clampedFocus}"]`)?.focus()
          }
          onOpen={(sample) => openOrigin(sampleRoute(runId, sample))}
          onNavigate={openOrigin}
        />
      </div>
    </section>
  );
}
