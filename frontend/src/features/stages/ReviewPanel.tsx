/**
 * WHY: 검토 (console-ia §3): the left panel filters the review board by 판정 (only the ones
 * present), by 검토자 (the people who decided, and 이름 없음), by 특이사항 grade (each explained in
 * one line) and by tags / bookmarks. The centre stays the review grid.
 */

import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { getRunTree } from "../../api/runs";
import { CommandButton } from "../../commands/CommandButton";
import { serializeRoute } from "../../router";
import { useRoute } from "../../state/hooks";
import { formatCount } from "../grid/gridUtils";
import { useReviewMap } from "../grid/reviewMap";
import {
  NOT_IN_REPORT_FILTER,
  reportChecklist,
  reviewerCounts,
  reviewerFilter,
  useReviewBoardRows,
} from "../review/boardModel";
import { TAG_MANAGER_COMMAND } from "../review/commands";
import { ReviewTagNodes } from "../review/ReviewTagNodes";
import { type CaseTagState, useCaseTags } from "../review/tagStore";
import { REVIEW_NODES, reviewCount } from "../tree/model";
import {
  FILE_LIST_LABEL,
  flagsPartialNotice,
  flagsUnavailableReason,
  flagTarget,
  NO_FLAGS_REASON,
  treeFlagsSection,
} from "../tree/model/flags";
import { useReviewCounts } from "./useReviewCounts";

const BOOKMARK_TAG = "북마크";

/** One line per 특이사항 grade link: what the grade means (the rule catalogue's grading). */
export const FLAG_GRADE_HELP = {
  A: "흔적 지우기·외부 IP 원격 접속처럼 사건과 바로 이어질 수 있는 강한 단서",
  B: "A에 주의 단서(B)까지: 더 넓게 보되 오탐도 늘어납니다",
} as const;

/** Left panel of the 검토 stage. */
export function ReviewPanel() {
  const { route } = useRoute();
  const runId = route.runId;
  const counts = useReviewCounts(runId);
  const { map } = useReviewMap(runId);
  const board = useReviewBoardRows(runId);
  // 특이사항 shortcuts (U-F4): the same `/tree` summary the 탐색 tree shows (shared query key).
  const tree = useQuery({
    queryKey: ["run-tree", runId],
    queryFn: () => getRunTree(runId as string),
    enabled: Boolean(runId),
    retry: false,
    staleTime: 30_000,
  });
  const flags = treeFlagsSection(tree.data);
  const caseTags = useCaseTags(runId);
  const { tags, notes, bookmarks } = useMemo(() => {
    const byTag = new Map<string, number>();
    let withNote = 0;
    for (const mark of map?.values() ?? []) {
      for (const tag of mark.tags) byTag.set(tag, (byTag.get(tag) ?? 0) + 1);
      if (mark.note) withNote += 1;
    }
    return {
      tags: [...byTag.entries()].sort((a, b) => b[1] - a[1]),
      notes: withNote,
      // Same source as the link (review rows tagged 북마크).
      bookmarks: byTag.get(BOOKMARK_TAG) ?? 0,
    };
  }, [map]);
  const rows = board.data;
  const reviewers = useMemo(() => (rows ? reviewerCounts(rows) : []), [rows]);
  const leftOut = useMemo(() => (rows ? reportChecklist(rows).relevantLeftOut.length : 0), [rows]);
  if (!runId) return <p className="pane-empty">케이스를 먼저 선택하세요.</p>;
  const onBoard = route.collection === "review";
  const reviewerOn = onBoard ? route.cf?.find((f) => f.col === "reviewer")?.value : undefined;
  const leftOutOn =
    onBoard &&
    route.status === "relevant" &&
    route.cf?.some((f) => f.col === "report" && f.value === "미포함");
  const link = (label: string, href: string, current: boolean, count?: number) => (
    <a className="stage-link" href={href} aria-current={current ? "page" : undefined}>
      <span>{label}</span>
      {count !== undefined ? <span className="badge muted">{formatCount(count)}</span> : null}
    </a>
  );
  // F12: a 판정 nobody made is not a filter; the one in the URL stays reachable.
  const statusNodes = REVIEW_NODES.filter(({ status }) => {
    const count = reviewCount(counts.data, status);
    return count === undefined || count > 0 || (onBoard && route.status === status);
  });
  const gradeA = flags?.byGrade.A ?? 0;
  const gradeB = gradeA + (flags?.byGrade.B ?? 0);
  const files = (flags?.fileGrades ?? [])
    .map(({ list, byGrade }) => ({ list, count: byGrade.A + byGrade.B }))
    .filter(({ count }) => count > 0);
  return (
    <div className="stage-panel" data-testid="review-panel">
      <h2 id="review-status-title">판정</h2>
      <ul aria-labelledby="review-status-title">
        <li>
          {link(
            "검토 보드 전체",
            serializeRoute({ runId, collection: "review" }),
            onBoard && !route.status && !route.tags?.length && !route.notes && !route.cf?.length,
            rows?.length,
          )}
        </li>
        {statusNodes.map(({ status, label }) => (
          <li key={status}>
            {link(
              label,
              serializeRoute({ runId, collection: "review", status }),
              onBoard && route.status === status && !leftOutOn,
              reviewCount(counts.data, status),
            )}
          </li>
        ))}
        {leftOut > 0 ? (
          <li>
            {link(
              "관련 있음 중 보고서 미포함",
              serializeRoute({ runId, collection: "review", status: "relevant", cf: NOT_IN_REPORT_FILTER }),
              Boolean(leftOutOn),
              leftOut,
            )}
          </li>
        ) : null}
      </ul>
      {counts.data && statusNodes.length === 0 ? (
        <p className="stage-note">아직 판정한 항목이 없습니다. 탐색에서 행을 고르고 R·X·I로 판정합니다.</p>
      ) : null}
      {reviewers.length > 0 ? (
        <>
          <h2 id="review-reviewer-title">검토자</h2>
          <ul aria-labelledby="review-reviewer-title" data-testid="review-reviewer-links">
            {reviewers.map(({ label, count }) => (
              <li key={label}>
                {link(
                  label,
                  serializeRoute({ runId, collection: "review", cf: reviewerFilter(label) }),
                  reviewerOn === label,
                  count,
                )}
              </li>
            ))}
          </ul>
        </>
      ) : null}
      <h2 id="review-flags-title">특이사항</h2>
      {flags ? (
        <>
          {flagsPartialNotice(tree.data) ? (
            <p className="stage-note" data-testid="review-flags-partial">
              {flagsPartialNotice(tree.data)}
            </p>
          ) : null}
          {gradeB > 0 || files.length ? (
            <ul aria-labelledby="review-flags-title" data-testid="review-flag-links">
              {gradeA > 0 ? (
                <li>
                  {link(
                    "특이사항 A",
                    serializeRoute({ runId, collection: "artifacts", flagGrade: "A" }),
                    false,
                    gradeA,
                  )}
                  <p className="stage-link-help">{FLAG_GRADE_HELP.A}</p>
                </li>
              ) : null}
              {files.map(({ list, count }) => (
                <li key={list}>
                  {link(
                    `특이사항 B 이상 (${FILE_LIST_LABEL[list]})`,
                    serializeRoute({ runId, ...flagTarget(list, { flagGrade: "B" }).target }),
                    false,
                    count,
                  )}
                </li>
              ))}
              <li>
                {link(
                  "특이사항 B 이상",
                  serializeRoute({ runId, collection: "artifacts", flagGrade: "B" }),
                  false,
                  gradeB,
                )}
                <p className="stage-link-help">{FLAG_GRADE_HELP.B}</p>
              </li>
            </ul>
          ) : (
            <p className="stage-note" data-testid="review-flags-none">
              이 처리 작업에서 A·B 등급 특이사항에 걸린 행이 없습니다.
            </p>
          )}
          {flags.zoneUndetermined ? (
            <p className="stage-note" data-testid="review-flags-zone-undetermined">
              시간대를 알 수 없어 사건 시간대 안인지 판정하지 못한 시각이{" "}
              {formatCount(flags.zoneUndetermined)}건 있습니다. 특이사항에 넣지 않았습니다.
            </p>
          ) : null}
          {flags.notEvaluated?.length ? (
            <p className="stage-note" data-testid="review-flags-not-evaluated">
              입력이 없어 판정하지 않은 지표가 {formatCount(flags.notEvaluated.length)}종 있습니다. 탐색
              트리의 특이사항에서 이유를 봅니다.
            </p>
          ) : null}
        </>
      ) : (
        <p className="stage-note" data-testid="review-flags-missing">
          {tree.isLoading
            ? "특이사항 요약을 불러오는 중…"
            : (flagsUnavailableReason(tree.data) ?? NO_FLAGS_REASON)}
        </p>
      )}
      <h2 id="review-tags-title">태그·북마크</h2>
      <ul aria-labelledby="review-tags-title">
        {bookmarks > 0 || (onBoard && route.tags?.length === 1 && route.tags[0] === BOOKMARK_TAG) ? (
          <li>
            {link(
              "북마크",
              serializeRoute({ runId, collection: "review", tags: [BOOKMARK_TAG] }),
              onBoard && route.tags?.length === 1 && route.tags[0] === BOOKMARK_TAG,
              bookmarks,
            )}
          </li>
        ) : null}
        {notes > 0 || (onBoard && route.notes === true) ? (
          <li>
            {link(
              "메모 있음",
              serializeRoute({ runId, collection: "review", notes: true }),
              onBoard && route.notes === true,
              notes,
            )}
          </li>
        ) : null}
        {showCaseTagNodes(caseTags) ? (
          // Case tags (AXIOM E3): colour, key and the case DB's count per tag.
          <ReviewTagNodes
            runId={runId}
            tags={caseTags.tags}
            current={onBoard && route.tags?.length === 1 ? (route.tags[0] ?? null) : null}
          />
        ) : (
          tags
            .filter(([tag]) => tag !== BOOKMARK_TAG)
            .map(([tag, count]) => (
              <li key={tag}>
                {link(
                  `#${tag}`,
                  serializeRoute({ runId, collection: "review", tags: [tag] }),
                  onBoard && route.tags?.length === 1 && route.tags[0] === tag,
                  count,
                )}
              </li>
            ))
        )}
      </ul>
      <CommandButton command={TAG_MANAGER_COMMAND} label="태그 관리…" />
    </div>
  );
}

/**
 * The 검토 tree lists case tags (colour, key, case DB count) once they are known; until then —
 * first load, or no case DB — the review map's own tags, so the section never renders empty
 * while the tags load. A refresh of already-loaded tags keeps showing them (no flicker per mark).
 */
export function showCaseTagNodes(state: Pick<CaseTagState, "exists" | "status" | "tags">): boolean {
  return state.exists && (state.status === "ready" || state.tags.length > 0);
}
