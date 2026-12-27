"""URL classification and AI service detection."""

from __future__ import annotations

import contextlib
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ..._shared import carried_numbers
from .constants import (
    AI_SERVICE_DOMAIN_PATTERNS,
    AI_SERVICE_DOMAINS,
    CLOUD_HOST_HINTS,
    EMAIL_HOST_HINTS,
    M365_COPILOT_CHAT_HOST,
    M365_COPILOT_CHAT_PATH,
    QUERY_HINT_KEYS,
    SEARCH_PAGES,
    SOCIAL_HOST_HINTS,
)


def infer_ai_service_from_path(path: Path) -> str:
    lowered = str(path).lower()
    for pattern, service in AI_SERVICE_DOMAIN_PATTERNS:
        if pattern.search(lowered):
            return service
    if "chatgpt" in lowered:
        return "ChatGPT"
    if "openai" in lowered:
        return "OpenAI"
    if "gemini" in lowered or "bard" in lowered:
        return "Gemini"
    if "anthropic" in lowered:
        return "Claude"
    return ""


def summarize_internet_usage(history_rows: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    usage_rows: list[dict[str, object]] = []
    for index, row in enumerate(history_rows):
        url = str(row.get("url") or "")
        parsed = safe_parse_url(url)
        if not parsed.scheme.startswith("http") or not parsed.netloc:
            continue
        title = str(row.get("title") or "")
        service = detect_ai_service(url, title)
        numbers, unread = carried_numbers(row, "visit_count")
        usage_rows.append(
            {
                "source_index": index,
                "url": url,
                "title": title,
                "domain": normalize_host(parsed.netloc),
                "category": classify_url(parsed, title, service),
                **numbers,
                "last_visited_at": row.get("last_visited_at"),
                "ai_service": service,
                "query_hint": extract_query_hint(url),
                **unread,
            }
        )
    return usage_rows


def extract_ai_usage(history_rows: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    ai_rows: list[dict[str, object]] = []
    for index, row in enumerate(history_rows):
        url = str(row.get("url") or "")
        title = str(row.get("title") or "")
        service = detect_ai_service(url, title)
        if not service:
            continue
        parsed = safe_parse_url(url)
        query_hint = extract_query_hint(url)
        numbers, unread = carried_numbers(row, "visit_count")
        ai_rows.append(
            {
                "source_index": index,
                "ai_service": service,
                "url": url,
                "domain": normalize_host(parsed.netloc),
                "title": title,
                **numbers,
                "last_visited_at": row.get("last_visited_at"),
                "query_hint": query_hint,
                "prompt_hint": query_hint,
                "confidence": ai_usage_confidence(service, url, title, query_hint),
                "evidence_note": "AI service visit detected from browser history; prompt contents may be absent from history.",
                **unread,
            }
        )
    return ai_rows


def detect_ai_service(url: str, title: str = "") -> str:
    parsed = safe_parse_url(url)
    host = normalize_host(parsed.netloc)
    lowered = f"{url} {title}".lower()
    if host_matches(host, M365_COPILOT_CHAT_HOST):
        path = parsed.path.lower().rstrip("/")
        if path == M365_COPILOT_CHAT_PATH or path.startswith(M365_COPILOT_CHAT_PATH + "/"):
            return "Microsoft 365 Copilot"
    for domain, service in AI_SERVICE_DOMAINS:
        if not host_matches(host, domain):
            continue
        if domain == "bing.com" and not any(token in lowered for token in ("copilot", "bing chat", "chat")):
            continue
        if domain == "notion.so" and "ai" not in lowered:
            continue
        return service
    # WHY: for a browser address the service name must be in its host or path: a page title or search
    # query ("Claude Monet - Wikipedia", ?q=copilot) is no evidence of AI use. Free text from export
    # and storage artifacts has no host and is read whole.
    named = f"{host} {parsed.path}".lower() if host else url.lower()
    if "chatgpt" in named:
        return "ChatGPT"
    if "claude" in named:
        return "Claude"
    if "perplexity" in named:
        return "Perplexity"
    if "copilot" in named or "bing chat" in named:
        return "Microsoft Copilot"
    return ""


def classify_url(parsed, title: str, ai_service: str) -> str:
    host = normalize_host(parsed.netloc)
    lowered = f"{host} {parsed.path} {parsed.query} {title}".lower()
    if ai_service:
        return "ai"
    if any(host_matches(host, token) for token in EMAIL_HOST_HINTS):
        return "email"
    if any(host_matches(host, token) for token in SOCIAL_HOST_HINTS):
        return "social"
    if any(host_matches(host, token) for token in CLOUD_HOST_HINTS):
        return "cloud"
    if _search_query_field(parsed):
        return "search"
    if any(token in lowered for token in ("download", ".zip", ".exe", ".dmg", ".pkg", ".msi")):
        return "download"
    return "web"


def extract_query_hint(url: str) -> str:
    query = parse_qs(safe_parse_url(url).query, keep_blank_values=False)
    for key in QUERY_HINT_KEYS:
        values = query.get(key)
        if not values:
            continue
        # WHY: parse_qs already decoded %xx and "+" of the URL format; a second decode turns a typed
        # "c++" into "c  " and "%41" into "A", a search the user never made.
        value = str(values[0]).strip()
        if value:
            return value[:240]
    return ""


def _query_fields(text: str) -> dict[str, list[str]]:
    try:
        return parse_qs(text, errors="strict")
    except UnicodeDecodeError:
        stated = parse_qs(text, encoding="latin-1")
        for key in ("ie", "ei"):
            # WHY: format: Google's "ei" is an identifier, so a value that names no encoding says nothing.
            with contextlib.suppress(LookupError, ValueError):
                return parse_qs(text, encoding=stated.get(key, [""])[-1] or "utf-8", errors="strict")
        # WHY: encoding: older Korean result pages have the words in EUC-KR, which is no valid UTF-8.
        return parse_qs(text, encoding="cp949", errors="replace")


def _search_query_field(parts) -> str:
    """The query field with the search words when ``parts`` is a page of a web search engine, else empty."""
    host, folder = normalize_host(parts.netloc), parts.path.strip("/").partition("/")[0].lower()
    return next((name for hosts, folders, name in SEARCH_PAGES if folder in folders and hosts.fullmatch(host)), "")


def search_term(url: str) -> str:
    """What was searched for at a search engine, by the address of its result page; empty for any other address."""
    return search_query(url)[1]


def search_query(url: str) -> tuple[str, str]:
    """``(query field, search words)`` of the result page of a search engine; two empty texts for any other address."""
    parts = safe_parse_url(url)
    key = _search_query_field(parts)
    if not key:
        return "", ""
    # WHY: format: a page that changes its search in place keeps the first one in the query and puts the last behind "#".
    terms = (" ".join(_query_fields(text).get(key, [""])[-1].split()) for text in (parts.fragment, parts.query))
    term = next(filter(None, terms), "")[:240]
    return (key, term) if term else ("", "")


def is_search_engine_host(host: str) -> bool:
    """True for a host of a web search engine whose result pages :func:`search_query` reads."""
    host = normalize_host(host)
    return any(hosts.fullmatch(host) for hosts, _folders, _field in SEARCH_PAGES)


def ai_usage_confidence(service: str, url: str, title: str, query_hint: str) -> float:
    if query_hint:
        return 0.9
    lowered = f"{url} {title}".lower()
    if service and service.lower().split()[0] in lowered:
        return 0.85
    return 0.75


def safe_parse_url(url: str):
    try:
        return urlparse(url)
    except ValueError:
        return urlparse("")


def normalize_host(host: str) -> str:
    host = host.lower().split("@")[-1]
    # WHY: URL format: an IPv6 address is written in brackets because it holds colons itself.
    if host.startswith("["):
        return host[1:].partition("]")[0]
    return host.split(":")[0].strip(".")


def host_matches(host: str, domain: str) -> bool:
    domain = domain.lower()
    return host == domain or host.endswith(f".{domain}")
