import { api } from "./client";

/**
 * 질문 팩: 수사관이 묻는 말 한 줄에 그 질문을 확인할 검색 조건을 묶어 둔 것
 * (`GET /api/question-packs`, 서버의 core/question_packs.py).
 */
export interface QuestionPack {
  id: string;
  question: string;
  category: string;
  keyword_packs: string[];
  keywords: string[];
  expanded_keywords: string[];
  collections: string[];
  artifact_kinds: string[];
  event_ids: string[];
  extensions: string[];
  references: string[];
  note: string;
  /** "builtin" 또는 이 질문이 온 사용자 파일 경로. */
  source_ref: string;
}

export interface QuestionPackCatalog {
  packs: QuestionPack[];
  categories: string[];
  /** 결과가 없다고 그 행위가 없었다는 뜻은 아니라는 등, 화면에 함께 보일 한계. */
  limits: string[];
}

export async function listQuestionPacks(): Promise<QuestionPackCatalog> {
  const payload = await api<Partial<QuestionPackCatalog>>("/api/question-packs");
  return {
    packs: Array.isArray(payload.packs) ? payload.packs : [],
    categories: Array.isArray(payload.categories) ? payload.categories : [],
    limits: Array.isArray(payload.limits) ? payload.limits : [],
  };
}

export { searchFromQuestion } from "./questionSearch";
