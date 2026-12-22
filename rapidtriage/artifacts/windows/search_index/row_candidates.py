"""Row candidates correlated from Windows.edb page and string pivots."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .constants import WINDOWS_SEARCH_TABLE_MARKERS
from .values import filename_from_path, first_url


def build_search_content_candidates(pivots: Mapping[str, object], *, limit: int = 50) -> list[str]:
    path_values = {str(value) for value in pivots.get("path_candidates") or []}
    url_values = {str(value) for value in pivots.get("url_candidates") or []}
    candidates: list[str] = []
    seen: set[str] = set()
    for value in pivots.get("extracted_strings") or []:
        text = str(value).strip()
        lowered = text.lower()
        if not text or text in path_values or text in url_values:
            continue
        if first_url(text) or re.search(r"(?i)(?:[a-z]:\\|\\\\)", text):
            continue
        if any(marker in lowered for markers in WINDOWS_SEARCH_TABLE_MARKERS.values() for marker in markers):
            continue
        if len(text) < 20 or " " not in text:
            continue
        if text in seen:
            continue
        seen.add(text)
        candidates.append(text[:1000])
        if len(candidates) >= limit:
            break
    return candidates


def build_search_row_candidates(pivots: Mapping[str, object], *, limit: int = 50) -> list[dict[str, object]]:
    page_rows = build_page_local_search_row_candidates(pivots, limit=limit)
    paths = [str(value) for value in pivots.get("path_candidates") or [] if str(value)]
    urls = [str(value) for value in pivots.get("url_candidates") or [] if str(value)]
    contents = [str(value) for value in pivots.get("content_candidates") or [] if str(value)]
    if not contents:
        contents = build_search_content_candidates(pivots)
    rows: list[dict[str, object]] = list(page_rows)
    seen: set[tuple[str, str, str]] = {
        (str(row.get("item_path") or ""), str(row.get("url") or ""), str(row.get("content_snippet") or ""))
        for row in page_rows
    }
    if page_rows or len(rows) >= limit:
        return rows[:limit]
    if paths:
        for index, item_path in enumerate(paths[:limit]):
            content = contents[index] if index < len(contents) else (contents[0] if contents else "")
            url = urls[index] if index < len(urls) else ""
            add_search_row_candidate(rows, seen, item_path, url, content, "path-content-url-position-correlation")
            if len(rows) >= limit:
                return rows
    for index, url in enumerate(urls[:limit]):
        content = contents[index] if index < len(contents) else (contents[0] if contents else "")
        add_search_row_candidate(rows, seen, "", url, content, "url-content-position-correlation")
        if len(rows) >= limit:
            return rows
    for index, content in enumerate(contents[:limit]):
        add_search_row_candidate(rows, seen, "", "", content, "content-string-candidate")
        if len(rows) >= limit:
            return rows
    return rows


def build_page_local_search_row_candidates(pivots: Mapping[str, object], *, limit: int) -> list[dict[str, object]]:
    page_map = pivots.get("ese_page_map") if isinstance(pivots.get("ese_page_map"), Mapping) else {}
    page_samples = [sample for sample in page_map.get("page_samples") or [] if isinstance(sample, Mapping)]
    rows: list[dict[str, object]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for sample in page_samples:
        path_candidates = [str(value) for value in sample.get("path_candidates") or [] if str(value)]
        url_candidates = [str(value) for value in sample.get("url_candidates") or [] if str(value)]
        content_candidates = [str(value) for value in sample.get("content_candidates") or [] if str(value)]
        if not path_candidates and not url_candidates and not content_candidates:
            continue
        page_offset = int(sample.get("page_offset") or 0)
        max_items = max(len(path_candidates), len(url_candidates), len(content_candidates), 1)
        for index in range(max_items):
            item_path = path_candidates[index] if index < len(path_candidates) else (path_candidates[0] if path_candidates else "")
            url = url_candidates[index] if index < len(url_candidates) else (url_candidates[0] if url_candidates else "")
            content = content_candidates[index] if index < len(content_candidates) else (content_candidates[0] if content_candidates else "")
            key = (item_path, url, content, page_offset)
            if key in seen or not any((item_path, url, content)):
                continue
            seen.add(key)
            rows.append(
                {
                    "item_path": item_path,
                    "file_name": filename_from_path(item_path),
                    "url": url,
                    "content_snippet": content[:1000],
                    "path_source": "page-local-native-path-string" if item_path else "",
                    "url_source": "page-local-native-url-string" if url else "",
                    "content_source": "page-local-native-content-string" if content else "",
                    "correlation_method": "page-local-path-url-content-correlation",
                    "page_local_correlation": True,
                    "page_index": int(sample.get("page_index") or 0),
                    "page_offset": page_offset,
                    "page_sha256": str(sample.get("page_sha256") or ""),
                    "page_table_marker_hits": {
                        str(family): [str(marker) for marker in markers]
                        for family, markers in dict(sample.get("table_marker_hits") or {}).items()
                    },
                    "field_presence_profile": search_row_field_presence_profile(item_path, url, content, sample),
                    "parser_confidence": search_row_candidate_confidence(
                        item_path,
                        url,
                        content,
                        "page-local-path-url-content-correlation",
                    ),
                }
            )
            if len(rows) >= limit:
                return rows
    return rows


def add_search_row_candidate(
    rows: list[dict[str, object]],
    seen: set[tuple[str, str, str]],
    item_path: str,
    url: str,
    content: str,
    method: str,
) -> None:
    key = (item_path, url, content)
    if key in seen or not any(key):
        return
    seen.add(key)
    rows.append(
        {
            "item_path": item_path,
            "file_name": filename_from_path(item_path),
            "url": url,
            "content_snippet": content[:1000],
            "path_source": "native-path-string" if item_path else "",
            "url_source": "native-url-string" if url else "",
            "content_source": "native-content-string" if content else "",
            "correlation_method": method,
            "field_presence_profile": search_row_field_presence_profile(item_path, url, content, {}),
            "parser_confidence": search_row_candidate_confidence(item_path, url, content, method),
        }
    )


def search_row_candidate_confidence(item_path: str, url: str, content: str, method: str) -> float:
    score = 0.32
    if item_path:
        score += 0.18
    if url:
        score += 0.12
    if content:
        score += 0.12
    if method.startswith("path-content"):
        score += 0.08
    if method.startswith("page-local"):
        score += 0.12
    return round(min(score, 0.74), 2)


def search_row_field_presence_profile(
    item_path: str,
    url: str,
    content: str,
    page_sample: Mapping[str, object],
) -> dict[str, bool]:
    marker_hits = dict(page_sample.get("table_marker_hits") or {}) if isinstance(page_sample, Mapping) else {}
    return {
        "item_path": bool(item_path),
        "file_name": bool(filename_from_path(item_path)),
        "url": bool(url),
        "content_snippet": bool(content),
        "page_offset": page_sample.get("page_offset") is not None if isinstance(page_sample, Mapping) else False,
        "page_hash": bool(page_sample.get("page_sha256")) if isinstance(page_sample, Mapping) else False,
        "property_store_marker": "property-store" in marker_hits,
        "content_index_marker": "content-index" in marker_hits,
        "deleted_state_marker": "deleted-state" in marker_hits,
    }


def page_candidate_confidence(
    paths: Sequence[str],
    urls: Sequence[str],
    contents: Sequence[str],
    table_marker_hits: Mapping[str, Sequence[str]],
) -> float:
    score = 0.34
    if paths:
        score += 0.14
    if urls:
        score += 0.08
    if contents:
        score += 0.12
    if table_marker_hits:
        score += min(0.18, len(table_marker_hits) * 0.05)
    return round(min(score, 0.76), 2)


def detect_search_table_families(pivots: Mapping[str, object]) -> list[str]:
    strings = [str(value) for value in pivots.get("extracted_strings") or []]
    lowered_blob = "\n".join(strings).lower()
    return [
        table_family
        for table_family, markers in WINDOWS_SEARCH_TABLE_MARKERS.items()
        if any(marker in lowered_blob for marker in markers)
    ]
