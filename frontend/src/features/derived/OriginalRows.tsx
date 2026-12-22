import { useQuery } from "@tanstack/react-query";
import { type KeyboardEvent, type RefObject, useEffect } from "react";
import type { Route } from "../../router";
import {
  type DerivedRow,
  type DerivedSample,
  type DerivedTableId,
  derivedErrorText,
  fetchDerivedValueRows,
} from "./api";
import { DerivedGraph } from "./DerivedGraph";
import { useDerivedStore } from "./store";
import { sampleLabel } from "./tables";

/** The chosen value's original rows, or its connection graph. */
export function OriginalRows({
  panelRef,
  headingId,
  runId,
  table,
  row,
  timezone,
  pendingFocus,
  onBack,
  onOpen,
  onNavigate,
}: {
  panelRef: RefObject<HTMLElement | null>;
  headingId: string;
  runId: string;
  table: DerivedTableId;
  row: DerivedRow | null;
  timezone: string;
  pendingFocus: RefObject<boolean>;
  onBack: () => void;
  onOpen: (sample: DerivedSample) => void;
  onNavigate: (route: Route) => void;
}) {
  const graphMode = useDerivedStore((s) => s.graphMode);
  const detail = useQuery({
    queryKey: ["derived-rows", runId, table, row?.normalized ?? ""],
    queryFn: ({ signal }) => fetchDerivedValueRows(runId, table, row?.normalized ?? "", signal),
    enabled: Boolean(row) && !graphMode,
    retry: false,
  });
  const samples = detail.data?.samples ?? [];
  useEffect(() => {
    if (!pendingFocus.current || !samples.length) return;
    pendingFocus.current = false;
    panelRef.current?.querySelector<HTMLElement>("button.derived-sample")?.focus();
  }, [samples, pendingFocus, panelRef]);

  const onKey = (event: KeyboardEvent<HTMLElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      onBack();
      return;
    }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const buttons = [...(panelRef.current?.querySelectorAll<HTMLElement>("button.derived-sample") ?? [])];
    const at = buttons.indexOf(document.activeElement as HTMLElement);
    const next = buttons[at + (event.key === "ArrowDown" ? 1 : -1)];
    if (next) {
      event.preventDefault();
      next.focus();
    }
  };

  return (
    <aside
      ref={panelRef}
      className="derived-rows"
      aria-labelledby={headingId}
      data-testid="derived-rows"
      onKeyDown={onKey}
    >
      <h3 id={headingId} className="derived-rows-title">
        {graphMode ? "연결 그래프" : "원본 행"}
        {row ? ` — ${row.value}` : ""}
      </h3>
      {!row ? (
        <p className="derived-hint">
          {graphMode
            ? "값을 고르면(클릭·Space·Enter) 값 → 원본 행 → 그 행의 다른 식별자 값을 2단계 그래프로 보여 줍니다."
            : "값을 고르면(클릭·Space·Enter) 그 값이 나온 원본 행이 여기에 나옵니다."}
        </p>
      ) : null}
      {row && graphMode ? (
        <DerivedGraph
          runId={runId}
          table={table}
          normalized={row.normalized}
          timezone={timezone}
          onNavigate={onNavigate}
        />
      ) : null}
      {row && !graphMode ? (
        <p className="derived-hint">
          {`건수 ${row.count.toLocaleString("ko-KR")} · 출처 ${Object.keys(row.families).length}개 계열 · 표본 최대 20행(계열마다 고르게)`}
        </p>
      ) : null}
      {row && table === "credentials" ? (
        <p className="derived-hint">원문은 저장하지 않습니다. 가린 값·길이·SHA-256으로만 대조하세요.</p>
      ) : null}
      {row && table === "urls" && row.examples?.length ? (
        <ul className="derived-examples" aria-label="URL 예">
          {row.examples.map((example) => (
            <li key={example} className="derived-mono">
              {example}
            </li>
          ))}
        </ul>
      ) : null}
      {detail.isPending && row && !graphMode ? <p className="derived-hint">원본 행을 불러오는 중…</p> : null}
      {detail.isError && !graphMode ? (
        <p className="derived-notice" role="alert">
          {derivedErrorText(detail.error)}
        </p>
      ) : null}
      {samples.length && !graphMode ? (
        <ul className="derived-samples" aria-label="원본 행 목록 (선택하면 해당 계열 표로 이동)">
          {samples.map((sample) => {
            const text = sampleLabel(sample, timezone);
            return (
              <li key={`${sample.kind}:${sample.record_index}:${sample.field}`}>
                <button
                  type="button"
                  className="derived-sample"
                  aria-label={`${text} — 원본 행 열기`}
                  title="해당 계열 표로 이동해 이 행을 선택합니다"
                  onClick={() => onOpen(sample)}
                >
                  {text}
                </button>
              </li>
            );
          })}
        </ul>
      ) : null}
    </aside>
  );
}
