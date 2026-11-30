import type { SearchOptions } from "./keywordPacks";
import type { QuestionPack } from "./questionPacks";

/** 질문의 컬렉션 이름 → 통합 검색의 범위 이름 (search·derived·registry 는 범위를 좁히지 않는다). */
const SOURCE_OF_COLLECTION: Record<string, string> = {
  docs: "documents",
  files: "files",
  artifacts: "artifacts",
  timeline: "timeline",
  indicators: "indicators",
};

/** 고른 질문이 만드는 검색: 검색어와 바꿀 옵션만 돌려준다(실행은 호출한 쪽에서). */
export function searchFromQuestion(pack: QuestionPack): {
  keywords: string[];
  options: Partial<SearchOptions>;
} {
  const sources = pack.collections.flatMap((name) => SOURCE_OF_COLLECTION[name] ?? []);
  return {
    keywords: [...pack.expanded_keywords],
    options: {
      keywordPacks: [...pack.keyword_packs],
      sources: [...new Set(sources)],
      extensions: pack.extensions.map((value) => value.replace(/^\./, "")),
    },
  };
}
