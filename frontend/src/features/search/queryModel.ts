/**
 * Search text ⇄ searches (plan search-2026-10-13 §4 `queryModel`).
 *
 * The routed `q` is the one source of truth for what the search grid shows. It is read as a list
 * of searches (the chips) plus how they combine; the server stays the only interpreter of each
 * search's own grammar. Plain words keep the scan search's meaning: every word is its own
 * search and a row matches when any of them does. A text that uses the grammar (an operator, a
 * `field:` clause) is one search, read by the server as written.
 */

import type { SearchOptions } from "../../api/keywordPacks";
import { type CollectionQuery, searchExtensions } from "../../contracts/collection";

/** How several searches show together: `any` = a row of any search, `all` = rows every search matches. */
export type SearchCombine = "any" | "all";

export interface SearchSelection {
  readonly searches: readonly string[];
  readonly combine: SearchCombine;
}

type SearchSpec = NonNullable<CollectionQuery["search"]>;

const OPERATORS: ReadonlySet<string> = new Set(["AND", "OR", "NOT"]);
/** `field:value` of the query grammar (`in:eventlog`, `data.LogonType:10`); not a URL or a drive path. */
const FIELD_CLAUSE = /^[a-z][a-z0-9_.]*:(?!\/\/|\\)/;

/** Pieces of a query text split at spaces and commas outside "…", (…), […] and /…/. */
function topLevelTokens(text: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let depth = 0;
  let quoted = false;
  let regex = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index] ?? "";
    if (quoted) {
      current += char;
      quoted = char !== '"';
      continue;
    }
    if (regex) {
      current += char;
      if (char === "\\") {
        current += text[index + 1] ?? "";
        index += 1;
      } else if (char === "/") regex = false;
      continue;
    }
    if (depth === 0 && (char === "," || /\s/.test(char))) {
      if (current) tokens.push(current);
      current = "";
      continue;
    }
    if (char === '"') quoted = true;
    else if (char === "/" && (current === "" || current.endsWith(":"))) regex = true;
    else if (char === "(" || char === "[") depth += 1;
    else if ((char === ")" || char === "]") && depth > 0) depth -= 1;
    current += char;
  }
  if (current) tokens.push(current);
  return tokens;
}

/** Inner text when `token` is exactly one parenthesised group: "(a b)" → "a b"; else null. */
function unwrapGroup(token: string): string | null {
  if (!token.startsWith("(") || !token.endsWith(")")) return null;
  let depth = 0;
  for (let index = 0; index < token.length; index += 1) {
    if (token[index] === "(") depth += 1;
    else if (token[index] === ")") {
      depth -= 1;
      if (depth === 0 && index < token.length - 1) return null;
    }
  }
  const inner = token.slice(1, -1).trim();
  return depth === 0 && inner ? inner : null;
}

/** `(a) OR (b)` / `(a) AND (b)`, the form `combineSearches` writes, read back into its searches. */
function groupedSelection(tokens: readonly string[]): SearchSelection | null {
  const operator = tokens[1];
  if (tokens.length % 2 === 0 || (operator !== undefined && operator !== "AND" && operator !== "OR")) {
    return null;
  }
  const searches: string[] = [];
  for (const [index, token] of tokens.entries()) {
    if (index % 2 === 1) {
      if (token !== operator) return null;
      continue;
    }
    const inner = unwrapGroup(token);
    if (inner === null) return null;
    searches.push(inner);
  }
  return { searches: [...new Set(searches)], combine: operator === "AND" ? "all" : "any" };
}

/** The searches a query text stands for. A text that uses the grammar stays one search. */
export function parseSearchInput(text: string): SearchSelection {
  const tokens = topLevelTokens(text);
  if (tokens.length === 0) return { searches: [], combine: "any" };
  const grouped = groupedSelection(tokens);
  if (grouped) return grouped;
  if (tokens.some((token) => OPERATORS.has(token) || token.startsWith("-") || FIELD_CLAUSE.test(token))) {
    return { searches: [text.trim()], combine: "any" };
  }
  return { searches: [...new Set(tokens)], combine: "any" };
}

/** The query text of a selection; `parseSearchInput` reads it back to the same selection. */
export function combineSearches(searches: readonly string[], combine: SearchCombine): string {
  const [only] = searches;
  if (searches.length === 1 && only !== undefined) {
    const parsed = parseSearchInput(only);
    return parsed.searches.length === 1 && parsed.searches[0] === only ? only : `(${only})`;
  }
  return searches.map((search) => `(${search})`).join(combine === "all" ? " AND " : " OR ");
}

/** Rows of `search` that no search in `others` matches. */
export function onlyQuery(search: string, others: readonly string[]): string {
  return others.length ? `(${search}) AND NOT (${combineSearches(others, "any")})` : search;
}

/**
 * A chip keeps its quotes so the query text reads back to the same selection; the request does
 * not. `"blue phrase"` is **one keyword** `blue phrase` — the backend matches the text, and a
 * keyword with quotes in it matches nothing.
 */
function asKeyword(search: string): string {
  const quoted = /^"([^"]*)"$/.exec(search);
  return quoted?.[1] ?? search;
}

/**
 * The grid's search spec for a selection under the search options.
 *
 * **Every option the popover shows is passed through.** Dropping one here is invisible: the
 * popover still shows it, the backend still accepts it, and the search quietly ignores it.
 * The `searchSpecOf` tests hold this against `SearchOptions` by name.
 */
export function searchSpecOf(selection: SearchSelection, options: SearchOptions): SearchSpec {
  return {
    keywords: selection.searches.map(asKeyword),
    combine: selection.combine,
    mode: options.mode,
    ...(options.mode === "fuzzy" ? { fuzzyDistance: options.fuzzyDistance } : {}),
    sources: options.sources.length ? [...options.sources] : undefined,
    extensions: options.extensions.length ? [...options.extensions] : undefined,
    pathContains: options.pathContains.trim() || undefined,
    proximityWindow: options.proximityWindow > 0 ? options.proximityWindow : undefined,
    ocr: options.ocr,
    keywordPacks: options.keywordPacks.length ? [...options.keywordPacks] : undefined,
    hideKnownGood: options.hideKnownGood,
  };
}

/** Scan-search sources the index can scope to (`in:`), by their index collection. */
const INDEX_COLLECTIONS: Readonly<Record<string, string>> = {
  documents: "docs",
  files: "files",
  artifacts: "artifacts",
  indicators: "indicators",
};

export function isIndexLiteral(keyword: string): boolean {
  if (!keyword.trim() || /[()"[\]]/.test(keyword)) return false;
  return keyword
    .split(/\s+/)
    .every(
      (part) =>
        !OPERATORS.has(part) &&
        !part.startsWith("-") &&
        (!/^[a-z][\w.-]*:/i.test(part) || /^(?:[a-z]:[\\/]|(?:https?|ftps?|file):\/\/)/i.test(part)) &&
        !/^\/(?:\\.|[^/\\])+\/i*$/.test(part),
    );
}

/** Where a search runs: the run's index, or the bounded scan when an option only the scan has is on. */
export type SearchPlan =
  | { readonly kind: "index"; readonly q: string }
  | { readonly kind: "scan"; readonly reason: string };

export function searchPlan(spec: SearchSpec, extensions: readonly string[] = []): SearchPlan {
  if (spec.mode !== "exact") {
    return { kind: "scan", reason: "유사 일치·정규식 방식은 색인 대신 원본을 스캔합니다." };
  }
  if (spec.hideKnownGood) {
    return { kind: "scan", reason: "known-good 숨기기는 원본 스캔에서만 적용됩니다." };
  }
  if (spec.pathContains || spec.proximityWindow || spec.ocr === false || spec.keywordPacks?.length) {
    return { kind: "scan", reason: "선택한 검색 조건은 원본 스캔에서만 적용됩니다." };
  }
  const collections: string[] = [];
  for (const source of spec.sources ?? []) {
    const collection = INDEX_COLLECTIONS[source];
    if (collection === undefined) {
      return { kind: "scan", reason: "선택한 검색 범위는 색인 대신 원본을 스캔합니다." };
    }
    collections.push(collection);
  }
  const allowed = searchExtensions(extensions, spec.extensions);
  if (!allowed) return { kind: "scan", reason: "두 확장자 필터에 공통 항목이 없습니다." };
  const scope = [
    ...(collections.length ? [`in:(${collections.join(", ")})`] : []),
    ...(allowed.length ? [`ext:(${allowed.map((ext) => ext.replace(/^\./, "")).join(", ")})`] : []),
  ];
  // WHY: The index interprets an unquoted space as AND, which could match different evidence records than a phrase chip.
  const terms = spec.keywords.map((word) =>
    isIndexLiteral(word) && /\s/.test(word) ? `"${word.replaceAll("\\", "\\\\")}"` : word,
  );
  const q = combineSearches(terms, spec.combine ?? "any");
  return { kind: "index", q: scope.length ? `(${q}) AND ${scope.join(" AND ")}` : q };
}
