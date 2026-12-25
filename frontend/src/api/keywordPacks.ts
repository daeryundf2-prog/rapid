import { api } from "./client";

export interface KeywordPack {
  name: string;
  label?: string;
  description?: string;
  keyword_count?: number;
  [key: string]: unknown;
}

export async function listKeywordPacks(): Promise<KeywordPack[]> {
  const payload = await api<{ packs: KeywordPack[] }>("/api/keyword-packs");
  return Array.isArray(payload.packs) ? payload.packs : [];
}

/** Options accepted by `GET /api/runs/{id}/search` (see routes_search.py). */
export interface SearchOptions {
  mode: "exact" | "fuzzy" | "regex";
  sources: string[];
  extensions: string[];
  pathContains: string;
  fuzzyDistance: number;
  proximityWindow: number;
  ocr: boolean;
  hideKnownGood: boolean;
  hideHashLists: string[];
  keywordPacks: string[];
  limit: number;
}

export const DEFAULT_SEARCH_OPTIONS: SearchOptions = {
  mode: "exact",
  sources: [],
  extensions: [],
  pathContains: "",
  fuzzyDistance: 1,
  proximityWindow: 0,
  ocr: true,
  hideKnownGood: false,
  hideHashLists: [],
  keywordPacks: [],
  limit: 500,
};

/** Search sources the unified search understands. */
export const SEARCH_SOURCES: Array<{ id: string; label: string }> = [
  { id: "documents", label: "문서" },
  { id: "files", label: "파일" },
  { id: "artifacts", label: "아티팩트" },
  { id: "web", label: "웹·브라우저" },
  { id: "timeline", label: "타임라인" },
  { id: "indicators", label: "지표" },
];
