"""Classification of recovered URLs and the browsing recovery profile."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from urllib.parse import parse_qsl, unquote_plus, urlparse

from ...core.ai_service_domains import AI_CHAT_SERVICE_DOMAINS
from ..windows.browser.urls import is_search_engine_host, search_query
from .constants import (
    PRIVATE_BROWSING_TERMS,
    SEARCH_QUERY_PARAM_NAMES,
)
from .pivot_values import compute_text_sha256


def classify_memory_url(url: str, context_preview: str = "") -> dict[str, object]:
    try:
        parsed = urlparse(url)
    except ValueError:
        # Carved memory strings can look like URLs to a human but still fail
        # strict urlparse validation (e.g. "[a-z0-9-]" bracketed hosts from
        # regex fragments). Treat them as unclassifiable pivots instead of
        # crashing the run.
        parsed = None
    host = ((parsed.hostname if parsed else None) or "").lower()
    context_lower = context_preview.lower()
    categories = ["web-url"]
    service = ""
    service_family = ""
    for domain, label in AI_CHAT_SERVICE_DOMAINS:
        if host == domain or host.endswith("." + domain):
            service = label
            service_family = "ai-service"
            categories.append("ai-service")
            break
    if not service and not host and any(token in context_lower for token in ("chatgpt", "claude", "gemini", "perplexity", "copilot")):
        service_family = "ai-service-context"
        categories.append("ai-service-context")
    if any(term in context_lower for term in PRIVATE_BROWSING_TERMS):
        categories.append("private-browsing-context")
    if host and is_search_engine_host(host):
        categories.append("search-engine")
    # WHY: a field named q, p or text is evidence of a search only on a search engine's result page or in a prompt to an AI
    # service; elsewhere it is a page number or a post id (blog.example/?p=4512).
    if service:
        query_terms = extract_url_query_terms(parsed.query if parsed else "")
    else:
        field, term = search_query(url)
        query_terms = [query_term(field, term)] if term else []
    if query_terms:
        categories.append("search-query")
    categories = sorted(set(categories))
    confidence = 0.48
    if "private-browsing-context" in categories:
        confidence += 0.22
    if "ai-service" in categories or "search-query" in categories:
        confidence += 0.16
    if "search-engine" in categories:
        confidence += 0.08
    return {
        "profile_version": "memory-url-classification-v3",
        "host": host,
        "scheme": parsed.scheme if parsed else "",
        "service": service,
        "service_family": service_family,
        "categories": categories,
        "query_terms": query_terms,
        "confidence": min(round(confidence, 2), 0.94),
        "reportability": "triage",
        "validation_guidance": "Memory/pagefile URL candidates can be stale or fragmented. Correlate with browser history, WebCacheV01, DNS, process context, and acquisition time before reporting.",
    }


def extract_url_query_terms(query: str) -> list[dict[str, str]]:
    terms: list[dict[str, str]] = []
    for key, value in parse_qsl(query, keep_blank_values=False):
        normalized_key = key.lower()
        if normalized_key not in SEARCH_QUERY_PARAM_NAMES:
            continue
        decoded = unquote_plus(value).strip()
        if not decoded:
            continue
        terms.append(query_term(normalized_key, decoded))
        if len(terms) >= 5:
            break
    return terms


def query_term(parameter: str, value: str) -> dict[str, str]:
    return {"parameter": parameter, "value_preview": value[:160], "value_sha256": compute_text_sha256(value)}


def build_memory_web_recovery_profile(pivots: Sequence[Mapping[str, object]], *, memory_file_kind: str) -> dict[str, object]:
    url_pivots = [pivot for pivot in pivots if pivot.get("type") == "url"]
    classified = [pivot.get("classification") for pivot in url_pivots if isinstance(pivot.get("classification"), Mapping)]
    category_counts: dict[str, int] = {}
    query_terms: list[dict[str, str]] = []
    ai_services: set[str] = set()
    private_count = 0
    for classification in classified:
        categories = [str(category) for category in classification.get("categories", [])]
        for category in categories:
            category_counts[category] = category_counts.get(category, 0) + 1
        if "private-browsing-context" in categories:
            private_count += 1
        service = str(classification.get("service") or "")
        if service:
            ai_services.add(service)
        for term in classification.get("query_terms", []):
            if isinstance(term, Mapping):
                query_terms.append(
                    {
                        "parameter": str(term.get("parameter") or ""),
                        "value_preview": str(term.get("value_preview") or ""),
                        "value_sha256": str(term.get("value_sha256") or ""),
                    }
                )
    return {
        "profile_version": "memory-web-recovery-profile-v1",
        "memory_file_kind": memory_file_kind,
        "url_candidate_count": len(url_pivots),
        "private_browsing_candidate_count": private_count,
        "ai_service_candidate_count": category_counts.get("ai-service", 0),
        "search_query_candidate_count": category_counts.get("search-query", 0),
        "category_counts": [{"category": key, "count": value} for key, value in sorted(category_counts.items())],
        "ai_services": sorted(ai_services),
        "query_term_samples": query_terms[:10],
        "coverage_status": "url-classification-present" if url_pivots else "no-url-candidates",
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "browser-history-webcache-dns-correlation-required",
            "fragmented-memory-url-false-positive-corpus-required",
        ],
        "validation_guidance": "Use this profile as a triage lead for private browsing, AI service, and search query residues. It is not proof of user navigation without corroborating browser/process/network evidence.",
    }
