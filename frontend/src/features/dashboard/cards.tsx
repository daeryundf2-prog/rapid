/**
 * 접수 dashboard cards (plan §9 X1). Each card receives its query results and
 * a navigation callback; data shaping lives in ./model.ts.
 */

import { useMutation, useQueries, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useId, useRef, useState } from "react";
import { announce } from "../../a11y";
import { type CaseNotes, type EvidenceSource, getKeywordHitCount, saveCaseNotes } from "../../api/dashboard";
import type { CanonicalCounts, RunWarning } from "../../api/runs";
import { ToneChip } from "../../components/ToneChip";
import { Icon } from "../../icons";
import { useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { formatCount } from "../grid/gridUtils";
import { stepNameLabel } from "../stages/stepLabels";
import { formatBytes, partitionLabel } from "../tree/model/evidence";
import { CardEmpty } from "./Card";
import { type DisclosureItem, isNotice } from "./disclosures";
import { evidenceItemCount, type KeywordRow } from "./model";

// --- 케이스 요약 노트 ---------------------------------------------------------

export function CaseNotesCard({ runId, notes }: { runId: string; notes: CaseNotes | undefined }) {
  const { timezone } = useTimezone();
  const client = useQueryClient();
  const [examiner, setExaminer] = useState("");
  const [summary, setSummary] = useState("");
  const [dirty, setDirty] = useState(false);
  const examinerId = useId();
  const summaryId = useId();
  const noteStateId = useId();

  useEffect(() => {
    if (notes && !dirty) {
      setExaminer(notes.examiner);
      setSummary(notes.summary);
    }
  }, [notes, dirty]);

  const latest = useRef({ examiner, summary });
  latest.current = { examiner, summary };
  const save = useMutation<CaseNotes, Error, { examiner: string; summary: string }>({
    mutationFn: (sent) => saveCaseNotes(runId, sent),
    onSuccess: (saved, sent) => {
      client.setQueryData(["case-notes", runId], saved);
      if (latest.current.examiner === sent.examiner && latest.current.summary === sent.summary)
        setDirty(false);
      announce("케이스 요약 노트를 저장했습니다");
    },
    onError: (error: unknown) =>
      announce(`노트 저장 실패: ${error instanceof Error ? error.message : String(error)}`, {
        politeness: "assertive",
      }),
  });

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (!save.isPending) save.mutate({ examiner, summary });
  };

  return (
    <form className="dash-notes" onSubmit={onSubmit} aria-busy={save.isPending}>
      <label htmlFor={examinerId}>검사자 이름</label>
      <input
        id={examinerId}
        className="dash-input"
        value={examiner}
        maxLength={200}
        placeholder="예: 홍길동 (디지털포렌식팀)"
        onChange={(event) => {
          setExaminer(event.target.value);
          setDirty(true);
        }}
      />
      <label htmlFor={summaryId}>케이스 요약</label>
      <textarea
        id={summaryId}
        className="dash-input"
        rows={4}
        maxLength={20000}
        value={summary}
        placeholder="사건 개요, 분석 목적, 주의할 점을 적어 두면 보고서의 분석 범위에 들어갑니다."
        onChange={(event) => {
          setSummary(event.target.value);
          setDirty(true);
        }}
      />
      <div className="dash-notes-foot">
        <button
          type="submit"
          className="button primary"
          aria-disabled={save.isPending || !dirty || undefined}
          aria-describedby={save.isPending || !dirty ? noteStateId : undefined}
        >
          {save.isPending ? "저장 중…" : "저장"}
        </button>
        {/* Saves/failures are announced through the shell live region (announce()). */}
        <span className="dash-note" id={noteStateId}>
          {dirty
            ? "저장하지 않은 변경이 있습니다"
            : notes?.updated_at
              ? `저장됨 · ${formatTimestamp(notes.updated_at, timezone)}`
              : "아직 저장된 노트가 없습니다"}
        </span>
      </div>
      {save.isError ? (
        <p className="error-banner">
          저장하지 못했습니다: {save.error instanceof Error ? save.error.message : String(save.error)}
        </p>
      ) : null}
      <p className="dash-note">
        검사자 이름과 요약은 케이스 보고서의 분석자·분석 범위가 비어 있을 때 채워집니다.
      </p>
    </form>
  );
}

/** WHY: evidence rows one card lists; the rest is counted under the list. */
const ISSUE_LIST_LIMIT = 100;

// --- 증거 소스 ---------------------------------------------------------------

export function EvidenceCard({
  source,
  counts,
  onOpenFiles,
}: {
  source: EvidenceSource;
  counts: CanonicalCounts | undefined;
  onOpenFiles: () => void;
}) {
  const items = evidenceItemCount(counts);
  const selected = source.partitions.find((partition) => partition.selected);
  return (
    <div className="dash-evidence">
      <p className="dash-evidence-name">
        <span className="mono break-all">{source.name}</span>
      </p>
      <dl className="detail-grid">
        <dt>유형</dt>
        <dd>{source.kind === "image" ? "디스크 이미지" : source.kind === "file" ? "파일" : "폴더"}</dd>
        <dt>크기</dt>
        <dd>{formatBytes(source.size_bytes)}</dd>
        <dt>위치</dt>
        <dd className="mono break-all">{source.path || "—"}</dd>
        <dt>항목 수</dt>
        <dd>
          {items !== undefined
            ? `${formatCount(items)} (파일 후보 ${formatCount(counts?.files ?? 0)} + 아티팩트 ${formatCount(counts?.artifacts ?? 0)})`
            : "처리 작업이 완료되면 표시됩니다"}
        </dd>
        <dt>선택 파티션</dt>
        <dd>{selected ? partitionLabel(selected) : source.partitions.length ? "선택 기록 없음" : "—"}</dd>
      </dl>
      {source.partitions.length ? (
        <table className="data-table dash-table" aria-label="파티션">
          <thead>
            <tr>
              <th scope="col">번호</th>
              <th scope="col">파일 시스템</th>
              <th scope="col">크기</th>
              <th scope="col">복구 대상</th>
            </tr>
          </thead>
          <tbody>
            {source.partitions.map((partition) => (
              <tr key={partition.number} className={partition.selected ? "selected" : undefined}>
                <td>{partition.number}</td>
                <td title={partition.description}>
                  {partition.filesystem === "unknown" ? "알 수 없음" : partition.filesystem.toUpperCase()}
                </td>
                <td>{formatBytes(partition.size_bytes)}</td>
                <td>
                  {partition.selected ? (
                    <button type="button" className="button ghost" onClick={onOpenFiles}>
                      선택됨 · 파일 보기
                    </button>
                  ) : (
                    <span className="dash-note">{partition.recommended ? "권장" : "—"}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="dash-note">
          {source.kind === "image"
            ? "이미지 단계가 파티션 표를 기록하지 않았습니다."
            : "폴더·파일 증거에는 파티션이 없습니다."}
        </p>
      )}
      {source.partition_gap_lines.length ? (
        // WHY: unpartitioned sectors can hold evidence bytes a partition-only view never reads.
        <ul className="dash-note dash-partition-gaps" aria-label="파티션 밖 영역">
          {source.partition_gap_lines.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

// --- 키워드 일치 ---------------------------------------------------------------

/** Per-keyword match counts are fetched one after another (bounded `limit`) once the card is open. */
export const KEYWORD_COUNT_LIMIT = 100;

export function KeywordCard({
  runId,
  rows,
  enabled,
  onOpen,
}: {
  runId: string;
  rows: KeywordRow[];
  enabled: boolean;
  onOpen: (row: KeywordRow) => void;
}) {
  const results = useQueries({
    queries: rows.map((row) => ({
      queryKey: [
        "keyword-hits",
        runId,
        row.query,
        KEYWORD_COUNT_LIMIT,
        (row.savedSearch?.sources ?? []).join(","),
      ],
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        getKeywordHitCount(runId, row.keywords, KEYWORD_COUNT_LIMIT, {
          sources: row.savedSearch?.sources,
          signal,
        }),
      enabled: false as boolean,
      retry: false,
      staleTime: 5 * 60_000,
    })),
  });
  // Sequential: row i starts once row i-1 has settled (avoids N parallel scans).
  const next = results.findIndex((result) => result.fetchStatus === "idle" && result.status === "pending");
  const anyFetching = results.some((result) => result.fetchStatus === "fetching");
  useEffect(() => {
    if (!enabled || anyFetching || next < 0) return;
    void results[next]?.refetch();
  }, [enabled, anyFetching, next, results]);

  if (rows.length === 0) {
    return (
      <CardEmpty title="키워드가 없습니다">
        처리 작업 모드에 기본 키워드가 없고 저장한 검색도 없습니다. 검색 노드에서 검색한 뒤 저장하면 여기에
        건수가 표시됩니다.
      </CardEmpty>
    );
  }
  return (
    <table className="data-table dash-table" aria-label="키워드별 일치 건수">
      <thead>
        <tr>
          <th scope="col">키워드</th>
          <th scope="col">출처</th>
          <th scope="col" className="num">
            일치
          </th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row, index) => {
          const result = results[index];
          const count = result?.data
            ? `${formatCount(result.data.count)}${result.data.capped ? "+" : ""}`
            : result?.isError
              ? "오류"
              : enabled
                ? null
                : "—";
          return (
            <tr key={row.id}>
              <td>
                <button
                  type="button"
                  className="dash-link"
                  onClick={() => onOpen(row)}
                  aria-label={`${row.label} 검색 열기`}
                >
                  {row.label}
                </button>
              </td>
              <td className="dash-note">{row.source === "profile" ? "처리 작업 모드" : "저장 검색"}</td>
              <td className="num" title={result?.isError ? String(result.error?.message ?? "") : undefined}>
                {count ?? (
                  <span className="dash-pending" title="불러오는 중">
                    <Icon name="spinner" className="dash-spin" />
                    <span className="sr-only">불러오는 중</span>
                  </span>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

// --- 공개 사항 ---------------------------------------------------------------

/** "단계 경고 N건" (+ " · 알림 M건" for notice-level messages: preview-only truncation). */
function warningsSummary(warnings: RunWarning[]): string {
  const notices = warnings.filter(isNotice).length;
  const real = warnings.length - notices;
  return [real ? `단계 경고 ${formatCount(real)}건` : "", notices ? `알림 ${formatCount(notices)}건` : ""]
    .filter(Boolean)
    .join(" · ");
}

/**
 * 공개 사항 (parser-quality r1): what this run could not do or did not do in full — missing
 * tools, caps, the evidence timezone, acquisition-copy times — plus the step warnings.
 */
export function DisclosuresCard({ items, warnings }: { items: DisclosureItem[]; warnings: RunWarning[] }) {
  if (!items.length && !warnings.length) {
    return (
      <CardEmpty title="공개 사항">
        이 처리 작업의 요약에는 공개 사항이 없습니다 (이전 버전에서 처리한 처리 작업일 수 있습니다).
      </CardEmpty>
    );
  }
  return (
    <div className="dash-disclosures" data-testid="disclosures-card">
      {items.length ? (
        <dl className="dash-disclosure-list">
          {items.map((item) => (
            <div key={item.id} className="dash-disclosure" data-tone={item.tone}>
              <dt>
                <ToneChip tone={item.tone === "warn" ? "warn" : ""}>{item.label}</ToneChip>
              </dt>
              <dd>{item.text}</dd>
            </div>
          ))}
        </dl>
      ) : null}
      {warnings.length ? (
        <details className="dash-details">
          <summary>{warningsSummary(warnings)}</summary>
          <ul className="dash-issues">
            {warnings.slice(0, ISSUE_LIST_LIMIT).map((warning, index) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: static read-only list
              <li key={index} data-level={warning.level || undefined}>
                <span className="mono">{warning.step ? stepNameLabel(String(warning.step)) : ""}</span>{" "}
                {isNotice(warning) ? "(알림) " : ""}
                {String(warning.message ?? "")}
              </li>
            ))}
            {warnings.length > ISSUE_LIST_LIMIT ? (
              <li>외 {formatCount(warnings.length - ISSUE_LIST_LIMIT)}건이 더 있습니다</li>
            ) : null}
          </ul>
        </details>
      ) : null}
    </div>
  );
}
