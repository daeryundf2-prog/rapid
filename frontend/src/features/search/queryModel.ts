/**
 * Search text ⇄ searches (plan search-2026-10-13 §4 `queryModel`).
 *
 * The routed `q` is the one source of truth for what the search grid shows. It is read as a list
 * of searches (the chips) plus how they combine; the server stays the only interpreter of each
 * search's own grammar. Plain words keep the scan search's meaning: every word is its own
 * search and a row matches when any of them does. A text that uses the grammar (an operator, a
 * `field:` clause) is one search, read by the server as written.
 */

import { DEFAULT_SEARCH_OPTIONS, type SearchOptions } from "../../api/keywordPacks";
import type { CollectionQuery } from "../../contracts/collection";

/** How several searches show together: `any` = a row of any search, `all` = rows every search matches. */
export type SearchCombine = "any" | "all";

export interface SearchSelection {
  readonly searches: readonly string[];
  readonly combine: SearchCombine;
  /** WHY: evidence: `all` only because the words stand side by side, so a scan, which cannot do it, may show any of them. */
  readonly implied?: true;
}

type SearchSpec = NonNullable<CollectionQuery["search"]>;

const OPERATORS: ReadonlySet<string> = new Set(["AND", "OR", "NOT"]);
/** `field:value` of the query grammar (`in:eventlog`, `data.LogonType:10`); not a URL or a drive path. */
const FIELD_CLAUSE = /^[a-z][a-z0-9_.]*:(?!\/\/|\\)/;
/** WHY: the field names the index grammar knows (core/search_index/query.py KNOWN_FIELDS); any other `name:` is evidence text. */
const INDEX_FIELD =
  /^(?:kw|word|re|near|time|around|tskind|in|type|actor|sid|computer|afterhours|gap|hash|md5|sha1|sha256|hashset|path|ext|extset|size|deleted|mismatch|archive|under|author|savedby|template|review|tag|note|bookmark|analysis|eventid|provider|channel|list|ip|host|url|email|iocset|user|logon|phone|rrn|card|account|regkey|regval|regdata|regtype|geo|camera|taken|phash|similar|data\.[a-z0-9_.-]+):/i;
const BARE_REGEX = /^\/(?:\\.|[^/\\\s])+\/i*$/;
const QUOTED = /^"([^"]*)"$/;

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
  const searches = [...new Set(tokens)];
  const inner = searches.map(unwrapGroup);
  if (searches.length > 1 && inner.every((search) => search !== null))
    return { searches: [...new Set(inner)], combine: "all", implied: true };
  return { searches, combine: "any" };
}

const TELEPHONE =
  /(?<![\d+])(?:\+?82[\s.-]*\(?0?\)?|\(?0)\d{1,2}[)\s.-]*\d{3,4}[\s.-]\d{4}(?!\d)[^\s,]*|(?<![\d,.])\d{1,3}(?:,\d{3})+(?:\.\d+)?(?![\d,])[^\s,]*/g;

/**
 * WHY: provenance: only the search box writes `(a) (b)`, where every word must be in the row, so a saved search, a question or
 * a link from before keeps its meaning. Words with commas between them stay alternatives, and a telephone number or an amount
 * with its own spaces and commas is one word.
 */
export function typedQuery(text: string): string {
  if (new RegExp(`^(?:${TELEPHONE.source})$`).test(text)) return /[\s,()]/.test(text) ? `"${text}"` : text;
  const whole = topLevelTokens(text).some((token) => /["/([]/.test(token))
    ? text
    : text.replace(TELEPHONE, (found) => (/[\s,]/.test(found) ? `"${found}"` : found));
  const tokens = topLevelTokens(whole);
  const plain = tokens.every(
    (token) =>
      !OPERATORS.has(token) && !token.startsWith("-") && !FIELD_CLAUSE.test(token) && !/^[(/]/.test(token),
  );
  const listed = whole.replace(/"[^"]*"/g, "").includes(",");
  return tokens.length > 1 && plain && !listed ? tokens.map((token) => `(${token})`).join(" ") : whole;
}

/** WHY: provenance: the field and the marked words show what was typed, not the groups that `typedQuery` writes. */
export function shownQuery(text: string): string {
  const { searches, implied } = parseSearchInput(text);
  return implied ? searches.join(" ") : text;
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
  const quoted = QUOTED.exec(search);
  return quoted?.[1] ?? search;
}

type RoutedSpec = SearchSpec & { readonly queries?: readonly string[]; readonly implied?: true };

const keywordQuery = (keyword: string) =>
  /\s/.test(keyword) ? `"${keyword.replace(/[\\"]/g, "\\$&")}"` : keyword;

function searchQueries(spec: RoutedSpec): readonly string[] {
  return spec.queries ?? spec.keywords.map(keywordQuery);
}

/**
 * The grid's search spec for a selection under the search options.
 *
 * **Every option the popover shows is passed through.** Dropping one here is invisible: the
 * popover still shows it, the backend still accepts it, and the search quietly ignores it.
 * The `searchSpecOf` tests hold this against `SearchOptions` by name.
 */
export function searchSpecOf(selection: SearchSelection, options: SearchOptions): RoutedSpec {
  const keywords = selection.searches.map(asKeyword);
  const written =
    options.mode !== "regex" &&
    selection.searches.some((search, index) => keywordQuery(keywords[index] ?? "") !== search);
  return {
    keywords,
    ...(written ? { queries: [...selection.searches] } : {}),
    combine: selection.combine,
    ...(selection.implied ? { implied: true as const } : {}),
    mode: options.mode,
    ...(options.mode === "fuzzy" ? { fuzzyDistance: options.fuzzyDistance } : {}),
    sources: options.sources.length ? [...options.sources] : undefined,
    extensions: options.extensions.length ? [...options.extensions] : undefined,
    pathContains: options.pathContains.trim() || undefined,
    proximityWindow: options.proximityWindow > 0 ? options.proximityWindow : undefined,
    ocr: options.ocr,
    keywordPacks: options.keywordPacks.length ? [...options.keywordPacks] : undefined,
    hideKnownGood: options.hideKnownGood,
    hideHashLists: options.hideHashLists.length ? [...options.hideHashLists] : undefined,
  };
}

function usesGrammar(query: string): boolean {
  if (QUOTED.test(query)) return false;
  const tokens = topLevelTokens(query);
  return (
    tokens.length > 1 ||
    tokens.some((token) => token.startsWith("-") || INDEX_FIELD.test(token) || BARE_REGEX.test(token))
  );
}

export function scanLimitation(spec: RoutedSpec): string | null {
  const all = spec.combine === "all" && spec.keywords.length > 1 && !spec.implied;
  const hides = Boolean(spec.hideHashLists?.length);
  if (!all && !hides && (spec.mode === "regex" || !searchQueries(spec).some(usesGrammar))) return null;
  return `원본 스캔에서는 ${all ? "'모두 일치'를" : hides ? "해시 목록으로 숨기기를" : "검색 연산자와 필드 조건을"} 적용할 수 없습니다. 검색 색인을 만들고, 색인에 없는 검색 옵션은 끄세요.`;
}

/** WHY: evidence: a scan cannot ask for every word of a search, so it says that it shows more. */
export function scanNote(spec: RoutedSpec): string | null {
  if (!spec.implied || spec.keywords.length < 2) return null;
  return "원본 스캔은 단어 중 하나라도 있는 항목을 모두 보여 줍니다. 모든 단어가 있는 항목만 보려면 검색 색인을 쓰거나 따옴표로 묶으세요.";
}

/** Scan-search sources the index can scope to (`in:`), by their index collection. */
const INDEX_COLLECTIONS: Readonly<Record<string, string>> = {
  documents: "docs",
  files: "files",
  artifacts: "artifacts",
  indicators: "indicators",
};

/** Where a search runs: the run's index, or the bounded scan when an option only the scan has is on. */
export type SearchPlan =
  | { readonly kind: "index"; readonly q: string; readonly hideHashLists?: readonly string[] }
  | { readonly kind: "scan"; readonly reason: string };

/** WHY: evidence: the options with which the index answers; none for a pattern, which it would look up as plain words. */
export function indexOptions(options: SearchOptions): Partial<SearchOptions> | null {
  if (options.mode === "regex") return null;
  const { pathContains, proximityWindow, ocr, hideKnownGood, keywordPacks } = DEFAULT_SEARCH_OPTIONS;
  const indexed = options.sources.every((source) => INDEX_COLLECTIONS[source] !== undefined);
  return {
    mode: "exact",
    sources: indexed ? options.sources : [],
    pathContains,
    proximityWindow,
    ocr,
    hideKnownGood,
    keywordPacks,
  };
}

export function searchPlan(spec: RoutedSpec, extensions: readonly string[] = []): SearchPlan {
  if (spec.mode !== "exact") {
    return { kind: "scan", reason: "유사 일치·정규식 방식은 색인 대신 원본을 스캔합니다." };
  }
  if (spec.hideKnownGood) {
    return { kind: "scan", reason: "알려진 정상 항목 숨기기는 원본 스캔에서만 적용됩니다." };
  }
  if (spec.pathContains || spec.proximityWindow || spec.ocr === false || spec.keywordPacks?.length) {
    return {
      kind: "scan",
      reason: "경로 포함·근접·OCR 제외·키워드 팩 옵션은 원본 스캔에서만 적용됩니다.",
    };
  }
  const collections: string[] = [];
  for (const source of spec.sources ?? []) {
    const collection = INDEX_COLLECTIONS[source];
    if (collection === undefined) {
      return { kind: "scan", reason: "선택한 검색 범위는 색인 대신 원본을 스캔합니다." };
    }
    collections.push(collection);
  }
  const extScope = (list: readonly string[] | undefined) =>
    list?.length ? [`ext:(${list.map((ext) => ext.trim().replace(/^\./, "")).join(", ")})`] : [];
  const scope = [
    ...(collections.length ? [`in:(${collections.join(", ")})`] : []),
    ...extScope(extensions),
    ...extScope(spec.extensions),
  ];
  const q = combineSearches(searchQueries(spec), spec.combine ?? "any");
  return {
    kind: "index",
    q: scope.length ? `(${q}) AND ${scope.join(" AND ")}` : q,
    ...(spec.hideHashLists?.length ? { hideHashLists: spec.hideHashLists } : {}),
  };
}
