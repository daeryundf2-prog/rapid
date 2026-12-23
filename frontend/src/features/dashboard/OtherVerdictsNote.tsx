import type { ReviewCounts } from "../../api/caseDb";
import { formatCount } from "../grid/gridUtils";

/** Verdicts in the run's case DB that this run does not show, with why: never merged, never silent. */
export function OtherVerdictsNote({ cases }: { cases: ReviewCounts["other_cases"] }) {
  if (!cases?.length) return null;
  return (
    <ul className="dash-other-verdicts" aria-label="표시하지 않은 판정" data-testid="other-verdicts">
      {cases.map((item) => (
        <li key={item.case_id}>
          판정 {formatCount(item.marks)}건, 메모 {formatCount(item.notes)}건이 결과 폴더의 케이스 DB에 따로
          있어 여기에 표시하지 않았습니다(사건 ID <span className="mono">{item.case_id}</span>).{" "}
          {item.same_run
            ? "같은 처리 작업을 다른 위치에서 불러와 남긴 것입니다."
            : "이 처리 작업의 것인지 확인할 수 없으니 원래 처리 결과 폴더를 불러와 확인하세요."}
        </li>
      ))}
    </ul>
  );
}
