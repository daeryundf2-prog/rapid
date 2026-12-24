import { useQuery } from "@tanstack/react-query";
import { ApiError } from "../../api/client";
import { getRunSummary } from "../../api/runs";
import { chipToneOf, ToneChip } from "../../components/ToneChip";
import { CardError } from "../dashboard/Card";
import { DisclosuresCard } from "../dashboard/cards";
import { disclosureDigest, disclosureItems, runWarnings } from "../dashboard/disclosures";
import { formatCount } from "../grid/gridUtils";
import { stepNameLabel, stepStatusLabel, stepWarningLabel } from "./stepLabels";

/** Count fields of a summary step, in the order the 건수 column prefers them, with their noun. */
const STEP_COUNT_KEYS: ReadonlyArray<[string, string]> = [
  ["record_count", "행"],
  ["artifact_count", "아티팩트"],
  ["candidate_count", "후보"],
  ["document_count", "문서"],
  ["event_count", "이벤트"],
  ["indicator_count", "지표"],
  ["match_count", "일치"],
  ["provider_count", "수집기"],
  ["extracted_count", "추출"],
  ["check_count", "점검"],
  ["count", "건"],
  ["output_count", "건"],
];

/** "후보 4,770" — the main count of a step, or "" when the step reports none. */
export function stepCountText(step: Record<string, unknown>): string {
  for (const [key, noun] of STEP_COUNT_KEYS) {
    const value = step[key];
    // Older summaries write counts as strings ("4770"): read those too.
    const count =
      typeof value === "number"
        ? value
        : typeof value === "string" && /^\d+$/.test(value.trim())
          ? Number(value)
          : Number.NaN;
    if (Number.isFinite(count)) return `${noun} ${formatCount(count)}`;
  }
  return "";
}

/** 비고 of a step: off by default, parser errors, risk checks, reuse, notices. */
export function stepNoteText(step: Record<string, unknown>): string {
  const notes: string[] = [];
  if (step.disabled === true) {
    const reason = typeof step.disabled_reason === "string" ? step.disabled_reason : "";
    notes.push(reason.includes("disabled-by-default") ? "기본 설정에서 꺼짐" : "꺼짐");
  }
  if (typeof step.parser_error_count === "number" && step.parser_error_count > 0)
    notes.push(`파서 오류 ${formatCount(step.parser_error_count)}`);
  if (typeof step.risk_check_count === "number" && step.risk_check_count > 0)
    notes.push(`위험 점검 ${formatCount(step.risk_check_count)}건`);
  if (typeof step.scanned_file_count === "number") notes.push(`스캔 ${formatCount(step.scanned_file_count)}`);
  if (step.reused === true) notes.push("이전 결과 재사용");
  const messages = Array.isArray(step.warning_messages) ? step.warning_messages.length : 0;
  if (messages > 0) notes.push(`메시지 ${messages}건`);
  return notes.join(" · ");
}

const text = (v: unknown) => (typeof v === "string" || typeof v === "number" ? String(v) : "");
const elapsedText = (step: Record<string, unknown>) =>
  text(step.elapsed_s ?? step.duration_s ?? step.elapsed);

// WHY: a warning or a parser error can mean unread evidence, so only a clean completed or skipped step folds away.
export function isQuietStep(step: Record<string, unknown>): boolean {
  return (
    ["completed", "skipped"].includes(text(step.status)) &&
    ["", "none", "notice"].includes(text(step.warning_level)) &&
    !(Number(step.parser_error_count) > 0)
  );
}

function StepTable({
  steps,
  timed,
  label,
}: {
  steps: ReadonlyArray<Record<string, unknown>>;
  timed: boolean;
  label: string;
}) {
  return (
    <div className="process-plan-wrap">
      <table className="analysis-history process-plan-table" aria-label={label}>
        <thead>
          <tr>
            <th scope="col">단계</th>
            <th scope="col">상태</th>
            <th scope="col" className="is-right">
              건수
            </th>
            <th scope="col">비고</th>
            {timed ? <th scope="col">소요</th> : null}
          </tr>
        </thead>
        <tbody>
          {steps.map((step, index) => {
            const id = text(step.step ?? step.name ?? step.kind);
            const status = text(step.status) ? stepStatusLabel(text(step.status)) : "";
            const warning = stepWarningLabel(text(step.warning_level));
            const messages = Array.isArray(step.warning_messages)
              ? step.warning_messages.filter((m): m is string => typeof m === "string")
              : [];
            return (
              // biome-ignore lint/suspicious/noArrayIndexKey: steps have no id; order is stable
              <tr key={index} data-status={text(step.status) || undefined}>
                <td title={id || undefined}>{id ? stepNameLabel(id) : `단계 ${index + 1}`}</td>
                <td>
                  {/* Step state as the shared dot + text chip (review #24). */}
                  {status ? (
                    <ToneChip tone={warning && warning !== status ? "warn" : chipToneOf(text(step.status))}>
                      {`${status}${warning && warning !== status ? ` · ${warning}` : ""}`}
                    </ToneChip>
                  ) : (
                    "—"
                  )}
                </td>
                <td className="is-right">{stepCountText(step) || "—"}</td>
                <td className="process-plan-note" title={messages.join("\n") || undefined}>
                  {stepNoteText(step) || "—"}
                </td>
                {timed ? <td>{elapsedText(step) || "—"}</td> : null}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function StepList({ runId, planned = false }: { runId: string; planned?: boolean }) {
  const summary = useQuery({
    queryKey: ["run-summary", runId],
    queryFn: () => getRunSummary(runId),
    retry: false,
  });
  const steps = (summary.data?.steps ?? []) as Array<Record<string, unknown>>;
  const disclosures = disclosureItems(summary.data);
  const warnings = runWarnings(summary.data);
  // WHY: a run that did not complete has no summary artifact (404 / 409); any other failure hides what it would disclose.
  const summaryError =
    summary.error && !(summary.error instanceof ApiError && [404, 409].includes(summary.error.status))
      ? summary.error
      : null;
  if (planned) {
    return disclosures.length || warnings.length ? (
      <details className="process-plan-disclosures" data-testid="process-disclosures">
        <summary data-testid="step-list.button.summary">{disclosureDigest(summary.data)}</summary>
        <DisclosuresCard items={disclosures} warnings={warnings} />
      </details>
    ) : summaryError ? (
      <CardError error={summaryError} />
    ) : null;
  }
  const timed = steps.some((step) => elapsedText(step) !== "");
  const quiet = steps.filter(isQuietStep);
  const attention = steps.filter((step) => !isQuietStep(step));
  const tally = new Map<string, number>();
  for (const step of steps) {
    const label = text(step.status) ? stepStatusLabel(text(step.status)) : "상태 없음";
    tally.set(label, (tally.get(label) ?? 0) + 1);
  }
  return (
    <section className="stage-section process-plan" aria-labelledby="process-plan-title">
      <div className="process-plan-head">
        <h3 id="process-plan-title">처리 계획</h3>
        {steps.length ? (
          <p className="process-plan-tally">
            {[`${steps.length}단계`, ...[...tally].map(([label, n]) => `${label} ${n}`)].join(" · ")}
          </p>
        ) : null}
      </div>
      {summaryError ? <CardError error={summaryError} /> : null}
      {disclosures.length || warnings.length ? (
        <details className="process-plan-disclosures" data-testid="process-disclosures">
          <summary data-testid="step-list.button.summary-2">{disclosureDigest(summary.data)}</summary>
          <DisclosuresCard items={disclosures} warnings={warnings} />
        </details>
      ) : null}
      {steps.length === 0 ? (
        summaryError ? null : (
          <p className="analysis-desc">
            {summary.isPending ? "단계 목록을 불러오는 중…" : "기록된 처리 단계가 없습니다."}
          </p>
        )
      ) : (
        <>
          {attention.length ? <StepTable steps={attention} timed={timed} label="확인할 처리 단계" /> : null}
          {quiet.length ? (
            <details className="stage-details" data-testid="process-quiet-steps">
              <summary>
                {attention.length ? "나머지 " : ""}완료·건너뛴 단계 {formatCount(quiet.length)}개
              </summary>
              <StepTable steps={quiet} timed={timed} label="완료·건너뛴 처리 단계" />
            </details>
          ) : null}
        </>
      )}
    </section>
  );
}
