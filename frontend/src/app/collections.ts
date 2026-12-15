import type { CollectionId, ReviewStatus } from "../contracts/collection";
import type { IconName } from "../icons";

/** Tree / palette order and Korean labels of the top-level collection nodes (plan §4.2). */
export const COLLECTION_NODES: ReadonlyArray<{ id: CollectionId; label: string; icon: IconName }> = [
  { id: "intake", label: "접수", icon: "inbox" },
  { id: "search", label: "검색 결과", icon: "search" },
  { id: "files", label: "파일/미디어", icon: "folder" },
  { id: "docs", label: "문서/메일", icon: "file-text" },
  { id: "artifacts", label: "아티팩트", icon: "layers" },
  { id: "timeline", label: "타임라인", icon: "clock" },
  { id: "indicators", label: "IOC/위험", icon: "shield" },
  { id: "review", label: "검토 보드", icon: "list" },
  { id: "outputs", label: "산출물", icon: "package" },
  { id: "process", label: "처리", icon: "cpu" },
  { id: "derived", label: "통합 보기", icon: "link" },
  { id: "registry", label: "레지스트리 탐색기", icon: "database" },
  // WHY: the status bar's "지금 어디" line fell back to the raw collection id (N20 evidence: installed-programs/user-activity had no label here).
  { id: "user-activity", label: "사용자 행위", icon: "link" },
  { id: "installed-programs", label: "설치 프로그램", icon: "link" },
];

export const COLLECTION_LABEL: Record<CollectionId, string> = {
  intake: "접수",
  search: "검색 결과",
  files: "파일/미디어",
  docs: "문서/메일",
  artifacts: "아티팩트",
  timeline: "타임라인",
  indicators: "IOC/위험",
  review: "검토 보드",
  outputs: "산출물",
  process: "처리",
  derived: "통합 보기",
  registry: "레지스트리 탐색기",
  analysis: "추가 분석",
  "user-activity": "사용자 행위",
  "installed-programs": "설치 프로그램",
};

/** Review status names (glossary: "선별" is only the name of this set). */
export const REVIEW_STATUS_LABEL: Record<ReviewStatus, string> = {
  relevant: "관련 있음",
  "needs-review": "재검토",
  excluded: "제외",
  "include-in-report": "보고서 포함",
};

export const RUN_MODE_LABEL: Record<string, string> = {
  fraud: "문서·부정 조사",
  seizure: "전수 수집",
  hacking: "침해사고",
  recovery: "복구",
};

/** Short display name of a run: last path segment of its evidence root. */
export function runDisplayName(run: {
  run_id: string;
  request?: { root?: string; output_dir?: string };
}): string {
  const root = run.request?.root || run.request?.output_dir || "";
  if (!root) return run.run_id.slice(0, 8);
  const normalized = root.replace(/[/\\]+$/, "");
  return normalized.split(/[/\\]/).pop() || normalized;
}
