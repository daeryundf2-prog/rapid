import { QueryClientContext } from "@tanstack/react-query";
import { type ReactNode, useContext, useEffect, useState } from "react";
import { getRunDashboard, type RunDashboard } from "../../../../api/dashboard";
import { runDisplayName } from "../../../../app/collections";
import type { GridRow } from "../../../../contracts/collection";
import type { ViewerTarget } from "../../../../contracts/viewer";
import { serializeRoute } from "../../../../router";
import { shownPath } from "../../../../state/evidenceView";
import { useRuns } from "../../../../state/hooks";
import { useCaseLinks } from "../../../case/caseLink";
import { dispatchCommand, useCommandContext } from "../../adapter";
import { ROWS_FOR_SOURCE_COMMAND } from "../../commands";
import { evidenceInfo, RECOVERY_LABELS } from "../../evidenceInfo";
import { artifactRowRoute } from "../../pivots";
import { recordByteRange } from "../../record";
import { hasRecordHead } from "../../recordHeadModel";
import { Fact } from "./Fact";

/**
 * The run's evidence source (partition) from the dashboard query the tree / 접수 already load (same
 * key); works without a QueryClient (unit tests render MetaView bare). Answers only for `runId`:
 * while another run's answer is all there is, the state is loading or failed — never the previous
 * run's partition beside this run's evidence number (D30-4).
 */
type RunEvidenceState =
  | { status: "ok"; evidence: RunDashboard["evidence_source"] | null }
  | { status: "loading" | "error" };

function useRunEvidence(runId: string): RunEvidenceState {
  const client = useContext(QueryClientContext);
  const [fetched, setFetched] = useState<{ runId: string; state: RunEvidenceState } | null>(null);
  useEffect(() => {
    if (!client || !runId) return;
    let live = true;
    client
      .fetchQuery({
        queryKey: ["run-dashboard", runId],
        queryFn: () => getRunDashboard(runId),
        staleTime: 60_000,
      })
      .then((next) => {
        if (live) setFetched({ runId, state: { status: "ok", evidence: next?.evidence_source ?? null } });
      })
      .catch(() => {
        if (live) setFetched({ runId, state: { status: "error" } });
      });
    return () => {
      live = false;
    };
  }, [client, runId]);
  if (!client || !runId) return { status: "ok", evidence: null };
  if (fetched?.runId === runId) return fetched.state;
  const cached = client.getQueryData<RunDashboard>(["run-dashboard", runId]);
  if (cached) return { status: "ok", evidence: cached.evidence_source ?? null };
  return { status: "loading" };
}

/** Why a tail fact is absent (U-F8: never a bare dash). */
export const TAIL_REASONS = {
  source: "없음 — 원본 파일이 없는 파생 항목입니다",
  partition: "파티션 정보 없음(폴더·논리 증거)",
  partitionLoading: "파티션 정보를 확인하는 중…",
  partitionError: "파티션 정보를 불러오지 못했습니다",
  recovery: "없음 — 파서가 복구 방법을 기록하지 않았습니다",
  deletion: "없음 — 할당 상태가 기록되지 않았습니다",
  offset: "없음 — 원본 안 오프셋이 기록되지 않았습니다",
  parser: "없음 — 파서 이름·버전이 기록되지 않았습니다",
  origin: "없음 — 파생 행이 아닙니다(이 행이 원본)",
} as const;

function selectedPartition(state: RunEvidenceState): string | null {
  const evidence = state.status === "ok" ? state.evidence : null;
  const partition = evidence?.partitions.find((p) => p.number === evidence.selected_partition);
  if (!partition) return null;
  return `파티션 ${partition.number}${partition.filesystem ? ` (${partition.filesystem.toUpperCase()})` : ""}`;
}

function missingPartition({ status }: RunEvidenceState): string {
  if (status === "loading") return TAIL_REASONS.partitionLoading;
  return status === "error" ? TAIL_REASONS.partitionError : TAIL_REASONS.partition;
}

function parserText(row: GridRow | null): string | null {
  const fields = row?.fields ?? {};
  const details = (fields.details && typeof fields.details === "object" ? fields.details : {}) as Record<
    string,
    unknown
  >;
  // Timeline rows name their source collection as the provider, not a parser.
  const providers = row?.ref.collection === "timeline" ? [] : [row?.provider, fields.provider];
  const name = [details.parser, ...providers].find((v) => typeof v === "string" && v) as string | undefined;
  const version = [details.parser_version, details.evtx_decoder_version, fields.parserVersion].find(
    (v) => (typeof v === "string" && v) || typeof v === "number",
  );
  if (!name && version === undefined) return null;
  const versionText =
    version === undefined ? "" : /^\d/.test(String(version)) ? `v${String(version)}` : String(version);
  return [name, versionText].filter(Boolean).join(" ");
}

/** The seven evidence facts: a value, or the reason it is absent (U-F8: never a bare dash). */
interface TailFact {
  term: string;
  value: ReactNode;
  /** Set when the fact has no value: the row drops into the fold, this sentence with it. */
  missing: string | null;
}

/** 증거 정보 전체 항목 수 — 접힘 요약("값 없음 n/7")이 세는 기준. */
export const TAIL_FACT_COUNT = 7;

/**
 * 증거 정보 (U-F8, AXIOM 세부 정보 규약): 소스(파티션·경로) · 복구 방법 · 삭제된 출처 · 위치(오프셋) ·
 * 증거 번호 · 파서 버전 · 원본 행 — the same seven facts on every row, at the end of the meta view.
 * 값이 있는 줄만 펴 두고, 없는 줄은 "값 없음 n/7" 접힘 안으로 내린다: 왜 없는지(법정에서 중요한
 * 사실)는 지우지 않고 한 번 펼치면 그대로 읽힌다.
 */
export function EvidenceTail({
  target,
  row,
  onOpenHex,
}: {
  target: ViewerTarget;
  row: GridRow | null;
  onOpenHex: (offset: number) => void;
}) {
  const ctx = useCommandContext();
  const { currentRun } = useRuns();
  const link = useCaseLinks((state) => state.byRun[target.runId]);
  const evidenceFacts = evidenceInfo(row);
  // Decoded records carry their byte range (EVTX record offset …) when no recovery offset exists.
  const info = { ...evidenceFacts, offset: evidenceFacts.offset ?? recordByteRange(row)?.offset ?? null };
  const evidence = useRunEvidence(target.runId);
  const partition = selectedPartition(evidence);
  const partitionText = partition ?? missingPartition(evidence);
  const parser = parserText(row);
  const sourceRecord = row?.fields.sourceRecord as { output?: unknown; row_index?: unknown } | undefined;
  const origin =
    row?.ref.collection === "timeline" && sourceRecord
      ? artifactRowRoute(target.runId, sourceRecord.output, sourceRecord.row_index)
      : null;
  // 위치: 레코드 요약(원본 위치 열기)이 같은 오프셋을 열 수 있으면 여기서는 값만 적는다.
  const headOpensOffset =
    info.offset !== null && hasRecordHead(row, target.runId) && recordByteRange(row)?.offset === info.offset;
  const offsetText =
    info.offset === null
      ? ""
      : `0x${info.offset.toString(16).toUpperCase()} (${info.offset.toLocaleString("ko-KR")})`;
  const facts: TailFact[] = [
    {
      term: "소스",
      // 원본도 파티션도 없으면 두 사유를 함께 적는다 (어느 쪽도 지우지 않는다). 파티션만 있어도
      // 원본이 없다는 사유는 남긴다 (D30-21).
      missing: target.sourcePath || partition ? null : `${TAIL_REASONS.source} · ${partitionText}`,
      value: (
        <>
          <span className="meta-tail-sub">{partitionText}</span>{" "}
          {target.sourcePath ? (
            <button
              type="button"
              className="viewer-button mono"
              title="이 원본에서 나온 행을 그리드에 표시합니다."
              onClick={() => void dispatchCommand(ROWS_FOR_SOURCE_COMMAND, ctx)}
            >
              {shownPath(target.sourcePath, target.runId)}
            </button>
          ) : (
            <span className="meta-tail-sub">{TAIL_REASONS.source}</span>
          )}
        </>
      ),
    },
    {
      term: "복구 방법",
      missing: info.recovery !== "—" ? null : TAIL_REASONS.recovery,
      value: (
        <>
          {info.recovery}
          {/* R3 §3.3: a carved row names where in its source it was carved from. */}
          {info.recovery === RECOVERY_LABELS.carving && info.offset !== null
            ? ` · 오프셋 0x${info.offset.toString(16).toUpperCase()}`
            : null}
        </>
      ),
    },
    {
      term: "삭제된 출처",
      missing: info.deletion !== "—" ? null : TAIL_REASONS.deletion,
      value: info.deletion,
    },
    {
      term: "위치",
      missing: info.offset !== null ? null : TAIL_REASONS.offset,
      value:
        info.offset === null ? null : headOpensOffset ? (
          <span className="mono">{offsetText}</span>
        ) : (
          <button
            type="button"
            className="viewer-button mono"
            title="헥스 보기에서 이 오프셋을 강조해 엽니다."
            onClick={() => onOpenHex(info.offset as number)}
          >
            {offsetText}
          </button>
        ),
    },
    {
      term: "증거 번호",
      missing: null,
      value: (
        <span className="mono viewer-break">
          {[link?.evidenceNumber || target.runId, currentRun ? runDisplayName(currentRun) : ""]
            .filter(Boolean)
            .join(" · ")}
        </span>
      ),
    },
    {
      term: "파서 버전",
      missing: parser ? null : TAIL_REASONS.parser,
      value: <span className="mono">{parser}</span>,
    },
    {
      term: "원본 행",
      missing: origin ? null : TAIL_REASONS.origin,
      value: origin ? (
        <a className="viewer-button" href={serializeRoute(origin)}>
          원본 아티팩트 행으로 이동
        </a>
      ) : null,
    },
  ];
  const known = facts.filter((fact) => fact.missing === null);
  const absent = facts.filter((fact) => fact.missing !== null);
  return (
    <section aria-label="증거 정보" data-testid="evidence-info" className="meta-evidence-tail">
      <h3 className="viewer-subtitle">증거 정보</h3>
      {known.length ? (
        <dl className="viewer-dl">
          {known.map((fact) => (
            <Fact key={fact.term} term={fact.term} className="viewer-break">
              {fact.value}
            </Fact>
          ))}
        </dl>
      ) : null}
      {absent.length ? (
        <details className="viewer-details" data-testid="evidence-info-empty">
          <summary>
            값 없음 {absent.length}/{TAIL_FACT_COUNT}
          </summary>
          <dl className="viewer-dl">
            {absent.map((fact) => (
              <Fact key={fact.term} term={fact.term} className="viewer-break">
                {fact.missing}
              </Fact>
            ))}
          </dl>
        </details>
      ) : null}
    </section>
  );
}
