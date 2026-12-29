import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { announce } from "../../a11y";
import { MiddlePath } from "../../components/MiddlePath";
import { pushToast } from "../../components/toastStore";
import type { GridRow } from "../../contracts/collection";
import { shownPath } from "../../state/evidenceView";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { ErrorText } from "../case/ErrorText";
import { Modal } from "../case/Modal";
import { notifyReviewApplied } from "../grid/reviewActions";
import { currentReviewer, nameReviewerOnce } from "../review/author";
import { toIsoBounds } from "../views/timelineRange";
import {
  type ActionSelection,
  type MarkRequest,
  markRows,
  type Relation,
  relatedSelection,
  relationReason,
  rowsSelection,
  type SelectionProfile,
  selectRows,
} from "./actionApi";
import { STATUS_CHOICES, type StatusChoice, summarize } from "./summary";
import "./actions.css";

export type ActionDialogTarget =
  | { mode: "analyze"; runId: string; rows: GridRow[] }
  | { mode: "related"; runId: string; row: GridRow };

const RELATIONS: { id: Relation; label: string }[] = [
  { id: "time_window", label: "같은 시간대" },
  { id: "same_path", label: "같은 경로" },
  { id: "same_name", label: "같은 파일 이름" },
];

export function ActionDialog({ target, onClose }: { target: ActionDialogTarget; onClose: () => void }) {
  const [relation, setRelation] = useState<Relation>("time_window");
  const [minutes, setMinutes] = useState(5);
  const [status, setStatus] = useState<StatusChoice>("needs-review");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const baseId = useId();
  const selected = target.mode === "analyze" ? rowsSelection(target.rows) : null;
  const unresolved = selected?.unresolved;
  const selection: ActionSelection | null =
    target.mode === "related"
      ? relatedSelection(target.row, relation, Math.max(1, minutes) * 60)
      : unresolved
        ? null
        : selected;
  const profile = useQuery({
    queryKey: ["actions.select", target.runId, selection],
    queryFn: ({ signal }) =>
      selection ? selectRows(target.runId, selection, 3, signal) : Promise.resolve(null),
    enabled: selection !== null,
    retry: false,
  });
  const data: SelectionProfile | null | undefined = profile.data;
  const request: MarkRequest | null = selection
    ? { selection, mark: { status }, dry_run: false, actor: { kind: "human", name: currentReviewer() } }
    : null;
  const count = data?.total ?? 0;
  const applyReason = !selection
    ? target.mode === "related"
      ? relationReason(target.row, relation)
      : unresolved
        ? `선택한 ${target.rows.length}건 중 ${unresolved.length}건의 출처 위치를 확인할 수 없어 일괄 표시를 보류했습니다. ${unresolved.slice(0, 3).join(", ")}`
        : "표시할 수 있는 행이 없습니다"
    : profile.isPending
      ? "건수를 세는 중입니다"
      : profile.error
        ? "선택을 분석하지 못했습니다"
        : count === 0
          ? "해당하는 행이 없습니다"
          : data?.over_limit
            ? `한 번에 ${data.limit.toLocaleString("ko-KR")}건까지 표시할 수 있습니다. 범위를 좁히세요`
            : busy
              ? "표시하는 중입니다"
              : undefined;
  const statusLabel = STATUS_CHOICES.find((choice) => choice.id === status)?.label ?? status;

  const apply = async () => {
    if (!request || applyReason) return;
    setBusy(true);
    setError(null);
    try {
      const reviewer = await nameReviewerOnce();
      const result = await markRows(target.runId, {
        ...request,
        actor: { kind: "human", name: reviewer },
      });
      notifyReviewApplied(target.runId);
      const message = `${(result.updated_count ?? count).toLocaleString("ko-KR")}건을 '${statusLabel}'(으)로 표시했습니다`;
      announce(message);
      pushToast(message, "ok");
      onClose();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  };

  const showInTimeline = () => {
    const range = data?.time_range;
    if (!range) return;
    const { from, to } = toIsoBounds({ fromMs: Date.parse(range.first), toMs: Date.parse(range.last) });
    useAppStore.getState().navigate({ runId: target.runId, collection: "timeline", from, to });
    onClose();
  };

  return (
    <Modal
      title={target.mode === "analyze" ? "선택 항목 분석" : "관련 항목 표시"}
      wide
      onClose={onClose}
      footer={
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            취소
          </button>
          <button
            type="button"
            className="button roomy primary"
            aria-disabled={applyReason ? true : undefined}
            title={applyReason}
            onClick={() => void apply()}
          >
            {count ? `${count.toLocaleString("ko-KR")}건 표시` : "표시"}
          </button>
        </>
      }
    >
      <div className="action-dialog">
        {target.mode === "related" ? (
          <>
            <p className="action-anchor">
              기준 행 <strong title={target.row.title}>{target.row.title}</strong>
            </p>
            <fieldset className="action-relations">
              <legend>무엇과 관련된 행인가</legend>
              {RELATIONS.map((choice) => (
                <label key={choice.id} className="action-relation">
                  <input
                    type="radio"
                    name={`${baseId}-relation`}
                    checked={relation === choice.id}
                    onChange={() => setRelation(choice.id)}
                  />
                  {choice.label}
                  {choice.id === "time_window" ? (
                    <span className="action-minutes">
                      ±
                      <input
                        type="number"
                        min={1}
                        max={1440}
                        aria-label="앞뒤 분"
                        value={minutes}
                        onChange={(event) => setMinutes(Number(event.target.value) || 1)}
                      />
                      분
                    </span>
                  ) : null}
                </label>
              ))}
            </fieldset>
          </>
        ) : null}

        <section className="action-profile" aria-busy={profile.isFetching}>
          {selection === null ? (
            <p className="action-note">{applyReason}</p>
          ) : profile.error ? (
            <ErrorText>
              {profile.error instanceof Error ? profile.error.message : String(profile.error)}
            </ErrorText>
          ) : data ? (
            <ProfileView profile={data} />
          ) : (
            <p className="action-note">건수를 세는 중…</p>
          )}
        </section>

        <div className="action-mark">
          <label>
            표시
            <select
              value={status}
              onChange={(event) =>
                setStatus(STATUS_CHOICES.find((choice) => choice.id === event.target.value)?.id ?? status)
              }
            >
              {STATUS_CHOICES.map((choice) => (
                <option key={choice.id} value={choice.id}>
                  {choice.label}
                </option>
              ))}
            </select>
          </label>
          {data?.time_range ? (
            <button type="button" className="button ghost" onClick={showInTimeline}>
              타임라인에서 이 구간 보기
            </button>
          ) : null}
        </div>
        {error ? <ErrorText key={error}>{error}</ErrorText> : null}
      </div>
    </Modal>
  );
}

function ProfileView({ profile }: { profile: SelectionProfile }) {
  const { timezone } = useTimezone();
  const lines = summarize(profile, timezone);
  const spoken = lines
    .map((line) => `${line.label} ${line.paths?.map((entry) => entry.path).join(", ") ?? line.value}`)
    .join(". ");
  useEffect(() => void announce(spoken), [spoken]);
  return (
    <dl className="action-facts">
      {lines.map((line) => (
        <div key={line.label}>
          <dt>{line.label}</dt>
          {line.paths ? (
            // One path a line: the leading folders shorten, the file name and its count stay.
            <dd className="action-paths">
              {line.paths.map((entry) => (
                <span key={entry.path} className="action-path">
                  <MiddlePath path={shownPath(entry.path)} whole />
                  <span className="action-path-count">({entry.count.toLocaleString("ko-KR")})</span>
                </span>
              ))}
            </dd>
          ) : (
            <dd>{line.value}</dd>
          )}
        </div>
      ))}
    </dl>
  );
}
