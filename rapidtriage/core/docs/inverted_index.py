"""Inverted docs index: build, load and query."""

from __future__ import annotations

import datetime as dt
import hashlib
import heapq
import json
import re
from array import array
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

from ..input_root import InputRoot, resolve_input_root
from ..models import DocumentCandidate
from ..textnorm import normalize_nfc, normalize_search_text

DOCS_INDEX_TOKEN_PATTERN = re.compile(r"[\w@./:-]{2,}", flags=re.UNICODE)
# v2: index terms are NFC + casefold (v1 used str.lower(), so NFD text indexed
# as decomposed jamo). v1 indexes still load; queries are normalized either way.
DOCS_INDEX_VERSION = 2
DOCS_INDEX_HOW_TO_CREATE = (
    "실행은 문서 색인 파일을 기본으로 만들지 않습니다. 필요하면 `rapidtriage run <증거> --mode <모드> --docs-index`로 "
    "처리하거나, `rapidtriage docs <증거 폴더> -k <키워드> --index-output <색인 파일>`로 색인만 따로 만드세요."
)


class Postings:
    """The documents of one term in order; read as ``{"document_id", "count"}`` rows."""

    __slots__ = ("pairs",)

    def __init__(self) -> None:
        self.pairs = array("Q")

    def __len__(self) -> int:
        return len(self.pairs) // 2

    def __iter__(self) -> Iterator[dict[str, int]]:
        for position in range(0, len(self.pairs), 2):
            yield {"document_id": self.pairs[position], "count": self.pairs[position + 1]}


class DocsIndexBuilder:
    """Collects the index one document at a time, so that no text of the evidence is kept."""

    def __init__(self) -> None:
        self.documents: list[dict[str, object]] = []
        self.terms: dict[str, Postings] = {}
        self.occurrences = 0
        self.indexed_count = 0

    def add(self, candidate: DocumentCandidate, text: str) -> None:
        token_counts = Counter(tokenize_index_terms(text))
        token_count = sum(token_counts.values())
        self.indexed_count += bool(text)
        self.occurrences += token_count
        document_id = len(self.documents)
        self.documents.append(
            {
                "id": document_id,
                "path": candidate.path,
                "kind": candidate.kind,
                "size": candidate.size,
                "modified_at": candidate.modified_at,
                "text_sha256": hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest(),
                "text_length": len(text),
                "token_count": token_count,
                "unique_token_count": len(token_counts),
            }
        )
        for term, count in sorted(token_counts.items()):
            postings = self.terms.get(term)
            if postings is None:
                postings = self.terms[term] = Postings()
            postings.pairs.extend((document_id, count))

    def payload(self, root: InputRoot | Path) -> dict[str, object]:
        return {
            "command": "docs-index",
            "version": DOCS_INDEX_VERSION,
            "root": str(resolve_input_root(root).root_path),
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "strategy": "processed-text-inverted-index",
            "analyzer": {
                "case_fold": True,
                "case_fold_method": "unicode-casefold",
                "unicode_normalization": "NFC",
                "token_pattern": DOCS_INDEX_TOKEN_PATTERN.pattern,
                "stores_full_text": False,
                "stores_text_hashes": True,
            },
            "summary": {
                "candidate_count": len(self.documents),
                "indexed_document_count": self.indexed_count,
                "term_count": len(self.terms),
                "token_occurrence_count": self.occurrences,
            },
            "documents": self.documents,
            "terms": self.terms,
        }


def tokenize_index_terms(text: str) -> list[str]:
    # Tokenize the NFC form (NFD combining marks are not ``\w`` and would split
    # words), then casefold each token; queries go through the same function.
    return [match[0].casefold()[:256] for match in DOCS_INDEX_TOKEN_PATTERN.finditer(normalize_nfc(text))]


def normalize_index_query_terms(keywords: Sequence[str]) -> list[str]:
    terms: list[str] = []
    seen: set[str] = set()
    for keyword in keywords:
        raw = str(keyword).strip()
        if not raw:
            continue
        tokens = tokenize_index_terms(raw)
        if not tokens:
            tokens = [normalize_search_text(raw)[:256]]
        for token in tokens:
            if token in seen:
                continue
            seen.add(token)
            terms.append(token)
    return terms


def load_docs_index(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("docs-index payload must be a JSON object")
    if payload.get("command") != "docs-index":
        raise ValueError("input is not a docs-index payload")
    if payload.get("strategy") != "processed-text-inverted-index":
        raise ValueError("unsupported docs-index strategy")
    if not isinstance(payload.get("documents"), list) or not isinstance(payload.get("terms"), dict):
        raise ValueError("docs-index payload is missing documents or terms")
    return payload


def query_docs_index(index_path: Path, keywords: Sequence[str], *, limit: int = 500) -> dict[str, object]:
    resolved = index_path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"문서 색인 파일이 없습니다: {resolved}. {DOCS_INDEX_HOW_TO_CREATE}")
    payload = load_docs_index(resolved)
    index_sha256 = hashlib.sha256(resolved.read_bytes()).hexdigest()
    result = search_docs_index_payload(payload, keywords, limit=limit)
    result["index_file"] = {
        "path": str(resolved),
        "sha256": index_sha256,
        "size": resolved.stat().st_size,
    }
    result["query_hash"] = hashlib.sha256(
        json.dumps(
            {
                "index_sha256": index_sha256,
                "terms": result["query"]["terms"],
                "limit": result["query"]["effective_limit"],
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8", errors="ignore")
    ).hexdigest()
    return result


MAX_SUBSTRING_EXPANSIONS_PER_TERM = 20000


def expand_index_query_terms(
    query_terms: Sequence[str],
    terms: Mapping[str, object],
    *,
    max_expansions: int = MAX_SUBSTRING_EXPANSIONS_PER_TERM,
) -> tuple[dict[str, list[str]], bool]:
    """Indexed tokens containing each query term (the term itself first)."""
    expansions: dict[str, list[str]] = {}
    truncated = False
    vocabulary = list(terms) if isinstance(terms, Mapping) else []
    for term in query_terms:
        if not term:
            continue
        found = [term] if term in terms else []
        for indexed in vocabulary:
            if indexed != term and term in indexed:
                if len(found) >= max_expansions:
                    truncated = True
                    break
                found.append(indexed)
        expansions[term] = found
    return expansions, truncated


def _count_query_terms(
    query_terms: Sequence[str],
    expansions: Mapping[str, Sequence[str]],
    terms: Mapping[str, object],
    documents: Mapping[int, object],
) -> dict[int, dict[str, int]]:
    """Occurrences per document of every query term, summed over the indexed tokens it expands to."""
    counts_by_doc: dict[int, dict[str, int]] = {}
    for term in query_terms:
        for indexed_term in expansions.get(term, [term]):
            rows = terms.get(indexed_term)
            if not isinstance(rows, list):
                continue
            for posting in rows:
                if not isinstance(posting, dict):
                    continue
                document_id = int(posting.get("document_id", -1))
                if document_id not in documents:
                    continue
                count = max(0, int(posting.get("count") or 0))
                counts = counts_by_doc.setdefault(document_id, {})
                counts[term] = counts.get(term, 0) + count
    return counts_by_doc


def search_docs_index_payload(
    index_payload: Mapping[str, object],
    keywords: Sequence[str],
    *,
    limit: int = 500,
) -> dict[str, object]:
    query_terms = normalize_index_query_terms(keywords)
    effective_limit = max(1, min(int(limit or 500), 5000))
    documents = {
        int(document["id"]): document
        for document in index_payload.get("documents", [])
        if isinstance(document, dict) and "id" in document
    }
    terms = index_payload.get("terms") if isinstance(index_payload.get("terms"), dict) else {}
    # Parser-quality r2: the index stores whole tokens only ("근로계약서를"),
    # so a query term is also matched inside longer indexed tokens
    # (substring over the vocabulary; Korean particles/compounds).
    expansions, expansion_truncated = expand_index_query_terms(query_terms, terms)
    counts_by_doc = _count_query_terms(query_terms, expansions, terms, documents)

    # WHY: each result's SHA-256 includes matched terms in query order. Keep that insertion
    # order while accumulating counts, then materialize only the requested rows.
    ranked = heapq.nsmallest(
        effective_limit,
        counts_by_doc,
        key=lambda doc_id: (-sum(counts_by_doc[doc_id].values()), str(documents[doc_id].get("path", "")), doc_id),
    )
    results = []
    for document_id in ranked:
        document = documents[document_id]
        counts = counts_by_doc[document_id]
        result_core = {
            "document_id": document_id,
            "source_locator": f"docs-index://document/{document_id}",
            "path": document.get("path"),
            "kind": document.get("kind"),
            "size": document.get("size"),
            "modified_at": document.get("modified_at"),
            "text_sha256": document.get("text_sha256"),
            "text_length": document.get("text_length"),
            "token_count": document.get("token_count"),
            "unique_token_count": document.get("unique_token_count"),
            "score": sum(counts.values()),
            "matched_terms": [{"term": term, "count": count} for term, count in counts.items()],
            "preview_available": False,
            "verification_hint": "Open the source document or run source-search/docs for hit context; docs-index stores no full extracted text.",
        }
        results.append(
            {
                **result_core,
                "result_hash": hashlib.sha256(
                    json.dumps(result_core, ensure_ascii=False, sort_keys=True).encode("utf-8", errors="ignore")
                ).hexdigest(),
            }
        )

    found_terms = {term for counts in counts_by_doc.values() for term in counts}
    short_terms = [term for term in query_terms if len(term) < 2]
    query_core = {
        "keywords": list(keywords),
        "terms": query_terms,
        "requested_limit": int(limit or 0),
        "effective_limit": effective_limit,
        "term_count": len(query_terms),
    }
    summary = {
        "document_count": len(documents),
        "term_count": len(terms) if isinstance(terms, dict) else 0,
        "query_term_count": len(query_terms),
        "matched_document_count": len(counts_by_doc),
        "returned_result_count": len(results),
        "truncated": len(counts_by_doc) > len(results),
        "missing_terms": [term for term in query_terms if term not in found_terms],
        "stores_full_text": False,
        "match_mode": "token+substring",
        "substring_expanded_terms": {term: len(expansions.get(term, [])) for term in query_terms},
        "substring_expansion_truncated": expansion_truncated,
        "recall_note": (
            "색인은 단어(토큰) 단위입니다: 질의어는 색인 토큰 안의 부분 문자열로도 찾습니다(예: '계약' → '근로계약서를'). "
            "토큰 경계를 넘는 구절은 찾지 못하며, 원문 확인은 문서 검색(docs/source-search)으로 하십시오."
            + (f" 한 글자 단어는 색인에 없어 '{', '.join(short_terms)}'은(는) 더 긴 단어 안에서만 찾았습니다." if short_terms else "")
            + (" 부분 일치 확장이 상한에 걸려 일부 토큰을 보지 않았습니다." if expansion_truncated else "")
        ),
    }
    output_core = {
        "command": "docs-index-search",
        "profile_version": "docs-index-query-v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": index_payload.get("root"),
        "index_strategy": index_payload.get("strategy"),
        "index_version": index_payload.get("version"),
        "query": query_core,
        "summary": summary,
        "results": results,
        "result_hashes": [item["result_hash"] for item in results],
        "commercial_claim_allowed": False,
        "commercial_blockers": [
            "source-viewer-hit-context-validation-required",
            "sqlite-fts-parity-diff-required",
            "million-row-runtime-evidence-required",
        ],
    }
    return {
        **output_core,
        "payload_hash": hashlib.sha256(
            json.dumps(output_core, ensure_ascii=False, sort_keys=True).encode("utf-8", errors="ignore")
        ).hexdigest(),
    }
