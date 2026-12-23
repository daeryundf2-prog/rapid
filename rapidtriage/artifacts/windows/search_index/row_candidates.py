"""Row candidates correlated from Windows.edb page and string pivots."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from ..._shared import first_url, mapping_field
from .constants import WINDOWS_SEARCH_TABLE_MARKERS
from .values import filename_from_path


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
    """One candidate per path, URL or content string (``limit`` of each), with its page when the page is known.

    Strings of the same page or of the same rank in their lists are not known to belong to one indexed item, so a
    candidate never carries two of them.
    """
    page_map = mapping_field(pivots, "ese_page_map")
    samples = [sample for sample in page_map.get("page_samples") or [] if isinstance(sample, Mapping)]
    rows = _single_string_rows(samples, limit)
    if rows:
        return rows
    contents = [value for value in pivots.get("content_candidates") or [] if str(value)]
    whole_file = {**pivots, "content_candidates": contents or build_search_content_candidates(pivots)}
    whole_file.pop("page_offset", None)
    return _single_string_rows([whole_file], limit)


def _single_string_rows(sources: Sequence[Mapping[str, object]], limit: int) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for list_name, field, kind in (
        ("path_candidates", "item_path", "path"),
        ("url_candidates", "url", "url"),
        ("content_candidates", "content_snippet", "content"),
    ):
        seen: set[tuple[str, object]] = set()
        for source in sources:
            page_offset = source.get("page_offset")
            for value in source.get(list_name) or []:
                text = str(value)[:1000] if kind == "content" else str(value)
                if not text or (text, page_offset) in seen or len(seen) >= limit:
                    continue
                seen.add((text, page_offset))
                rows.append(_single_string_row(field, kind, text, source))
    return rows


def _single_string_row(field: str, kind: str, text: str, source: Mapping[str, object]) -> dict[str, object]:
    on_page = source.get("page_offset") is not None
    values = {"item_path": "", "url": "", "content_snippet": "", field: text}
    row: dict[str, object] = {
        **values,
        "file_name": filename_from_path(values["item_path"]),
        "string_kind": kind,
        "correlation_method": "single-string-on-page" if on_page else "single-string-in-file",
        "field_presence_profile": search_row_field_presence_profile(
            values["item_path"], values["url"], values["content_snippet"], source if on_page else {}
        ),
        "parser_confidence": 0.5 if on_page else 0.4,
    }
    if on_page:
        row.update(
            page_index=int(source.get("page_index") or 0),
            page_offset=int(source.get("page_offset") or 0),
            page_sha256=str(source.get("page_sha256") or ""),
            page_table_marker_hits={
                str(family): [str(marker) for marker in markers]
                for family, markers in dict(source.get("table_marker_hits") or {}).items()
            },
        )
    return row


def search_row_field_presence_profile(
    item_path: str,
    url: str,
    content: str,
    page_sample: Mapping[str, object],
) -> dict[str, bool]:
    """Fields of the candidate, and the table markers of its page (not of the candidate itself)."""
    marker_hits = dict(page_sample.get("table_marker_hits") or {})
    return {
        "item_path": bool(item_path),
        "file_name": bool(filename_from_path(item_path)),
        "url": bool(url),
        "content_snippet": bool(content),
        "page_offset": page_sample.get("page_offset") is not None,
        "page_hash": bool(page_sample.get("page_sha256")),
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
