import type { IconName } from "../../icons";
import type { IntakeCard } from "../../telemetry/telemetry";

export const CARD_IDS = [
  // WHY: case identity and its evidence first (AXIOM adoption E1): the first three stay open on a first visit.
  "case-info",
  "case-evidence",
  "case-memo",
  "unanalyzed",
  "notes",
  "evidence",
  "categories",
  "artifact-families",
  "processing",
  "disclosures",
  "review",
  "keywords",
  "exports",
  "start",
] as const;
export type CardId = (typeof CARD_IDS)[number];

/**
 * Collapsed until the examiner opens them (the overview above already carries their headline).
 * 시작할 곳 stays open: whoever opens a case for the first time must see what to do next without
 * hunting for it (console complexity review).
 */
export const DEFAULT_COLLAPSED_CARDS: readonly CardId[] = CARD_IDS.slice(3).filter((id) => id !== "start");

// WHY: this event's schema (approved-p0.json event:intake.card_opened) lists these card kinds; a CardId this table does not name still records "other" so no dashboard card is left uncounted.
export const CARD_KIND: Partial<Record<CardId, IntakeCard>> = {
  unanalyzed: "unanalyzed",
  evidence: "evidence_source",
};

export const CARD_META: Record<CardId, { title: string; icon: IconName }> = {
  "case-info": { title: "사건 정보", icon: "inbox" },
  "case-evidence": { title: "증거 목록", icon: "hard-drive" },
  "case-memo": { title: "케이스 메모", icon: "message" },
  unanalyzed: { title: "분석 못 한 데이터", icon: "alert" },
  notes: { title: "케이스 요약 노트", icon: "file-text" },
  evidence: { title: "증거 소스", icon: "hard-drive" },
  categories: { title: "아티팩트 범주", icon: "layers" },
  "artifact-families": { title: "아티팩트 계열별 행 수", icon: "layers" },
  processing: { title: "케이스 처리 세부", icon: "clock" },
  disclosures: { title: "공개 사항", icon: "alert" },
  review: { title: "태그 및 리뷰 상태", icon: "tag" },
  keywords: { title: "키워드 일치", icon: "search" },
  exports: { title: "내보내기/보고서 이력", icon: "download" },
  start: { title: "시작할 곳", icon: "arrow-right" },
};
