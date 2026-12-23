import type { IntakeCard } from "../../telemetry/telemetry";

export const CARD_IDS = [
  // WHY: case identity and its evidence first (AXIOM adoption E1), then what the run could not read.
  "case-info",
  "case-evidence",
  "unanalyzed",
  "disclosures",
  "evidence",
  "case-memo",
  "notes",
  "keywords",
] as const;
export type CardId = (typeof CARD_IDS)[number];

export const DEFAULT_COLLAPSED_CARDS: readonly CardId[] = ["disclosures", "evidence", "notes", "keywords"];

// WHY: this event's schema (approved-p0.json event:intake.card_opened) lists these card kinds; a CardId this table does not name still records "other" so no dashboard card is left uncounted.
export const CARD_KIND: Partial<Record<CardId, IntakeCard>> = {
  unanalyzed: "unanalyzed",
  evidence: "evidence_source",
};

export const CARD_TITLE: Record<CardId, string> = {
  "case-info": "사건 정보",
  "case-evidence": "증거 목록",
  "case-memo": "케이스 메모",
  unanalyzed: "분석 못 한 데이터",
  notes: "케이스 요약 노트",
  evidence: "증거 소스",
  disclosures: "공개 사항",
  keywords: "키워드 일치",
};
