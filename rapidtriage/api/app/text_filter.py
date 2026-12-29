"""Server-side quick text and type filters shared by run listing endpoints."""

from __future__ import annotations

import os
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from functools import lru_cache

from fastapi import HTTPException

from ...core.derived.engine import read_key
from ...core.triage_rules import load_catalog

MAX_TEXT_QUERY_CHARS = 500
MAX_TYPE_FILTER_VALUES = 256
MAX_TYPE_VALUE_CHARS = 200


def nfc_fold(value: object) -> str:
    return unicodedata.normalize("NFC", str(value or "")).casefold()


def normalize_extension(value: object) -> str:
    return nfc_fold(str(value or "").strip().lstrip("."))


def parse_text_query(q: str | None) -> tuple[str, ...] | None:
    if q is None:
        return None
    trimmed = str(q).strip()
    if not trimmed:
        return None
    if len(trimmed) > MAX_TEXT_QUERY_CHARS:
        raise ValueError(f"빠른 필터(q)는 {MAX_TEXT_QUERY_CHARS}자 이하여야 합니다")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in trimmed):
        raise ValueError("빠른 필터(q)에 제어 문자를 쓸 수 없습니다")
    tokens = tuple(part for part in nfc_fold(trimmed).split() if part)
    return tokens or None


def parse_text_query_or_422(q: str | None) -> tuple[str, ...] | None:
    try:
        return parse_text_query(q)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def parse_type_values(
    values: Sequence[str],
    *,
    param: str,
    normalize_ext: bool = False,
) -> frozenset[str] | None:
    cleaned: list[str] = []
    for raw in values:
        text = str(raw).strip()
        if not text:
            continue
        if len(text) > MAX_TYPE_VALUE_CHARS:
            raise ValueError(f"{param} 값은 {MAX_TYPE_VALUE_CHARS}자 이하여야 합니다")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
            raise ValueError(f"{param} 값에 제어 문자를 쓸 수 없습니다")
        norm = normalize_extension(text) if normalize_ext else nfc_fold(text)
        if norm:
            cleaned.append(norm)
    unique = frozenset(cleaned)
    if values and not unique:
        raise ValueError(f"{param} 값이 비어 있습니다 — 값을 지정하거나 조건을 빼세요")
    if len(unique) > MAX_TYPE_FILTER_VALUES:
        raise ValueError(f"{param} 값은 최대 {MAX_TYPE_FILTER_VALUES}개까지 지정할 수 있습니다")
    return unique or None


def parse_type_values_or_422(
    values: Sequence[str],
    *,
    param: str,
    normalize_ext: bool = False,
) -> frozenset[str] | None:
    try:
        return parse_type_values(values, param=param, normalize_ext=normalize_ext)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _append_scalarish(parts: list[str], value: object) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, (str, int, float)):
        text = str(value)
        if text:
            parts.append(text)
    elif isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, (str, int, float)) and not isinstance(item, bool):
                text = str(item)
                if text:
                    parts.append(text)


@lru_cache(maxsize=1)
def _nested_column_keys() -> tuple[str, ...]:
    """Catalogue grid columns read from inside a nested ``details`` value (``event_data.ClientAddress``, ``fields.MESSAGE``)."""
    keys = {
        str(key)
        for family in load_catalog().families
        for column in [*(family.get("core_columns") or []), *(family.get("aux_columns") or [])]
        for key in (column.get("key"), *(column.get("aliases") or ()))
        if key and "." in str(key)
    }
    return tuple(sorted(keys))


def _row_haystack(row: Mapping[str, object], collection: str) -> str:
    parts: list[str] = []
    if collection in ("artifacts", "analysis"):
        _append_scalarish(parts, row.get("path"))
        _append_scalarish(parts, row.get("source_path"))
        _append_scalarish(parts, row.get("artifact_type"))
        provider = row.get("provider")
        if isinstance(provider, Mapping):
            _append_scalarish(parts, provider.get("name"))
        else:
            _append_scalarish(parts, provider)
        _append_scalarish(parts, row.get("matched_rules"))
        record = row.get("artifact_record")
        if isinstance(record, Mapping):
            _append_scalarish(parts, record.get("artifact_type"))
            source = record.get("source")
            if isinstance(source, Mapping):
                _append_scalarish(parts, source.get("source_path"))
        details = row.get("details")
        if isinstance(details, Mapping):
            for val in details.values():
                _append_scalarish(parts, val)
            for key in _nested_column_keys():
                _append_scalarish(parts, read_key(details, key))
    elif collection == "files":
        for key in (
            "name",
            "path",
            "extension",
            "categories",
            "sha256",
            "deletion_state",
            "known_good_status",
            "filesystem",
            "source_image",
            "match_method",
            "modified_at",
            "fs_modified_at",
        ):
            _append_scalarish(parts, row.get(key))
        hashes = row.get("hashes")
        if isinstance(hashes, Mapping):
            _append_scalarish(parts, hashes.get("sha256"))
        recovery = row.get("recovery")
        if isinstance(recovery, Mapping):
            _append_scalarish(parts, recovery.get("candidate_kind"))
            _append_scalarish(parts, recovery.get("deletion_state"))
    elif collection == "timeline":
        for key in (
            "event_type",
            "source",
            "summary",
            "path",
            "input_file",
            "timestamp",
            "timestamp_kind",
            "ts_kind",
            "timestamp_label",
            "labels",
        ):
            _append_scalarish(parts, row.get(key))
        details = row.get("details")
        if isinstance(details, Mapping):
            for val in details.values():
                _append_scalarish(parts, val)
    elif collection == "docs":
        for key in ("path", "title", "kind", "matched_keywords", "preview", "text_status", "text_reason"):
            _append_scalarish(parts, row.get(key))
        omitted = row.get("attachments_not_indexed")
        if isinstance(omitted, list):
            for attachment in omitted:
                if isinstance(attachment, Mapping):
                    _append_scalarish(parts, attachment.get("name"))
    elif collection == "indicators":
        for key in ("value", "type", "classification", "risk_flags"):
            _append_scalarish(parts, row.get(key))
        sources = row.get("sources")
        if isinstance(sources, list):
            for source in sources:
                if isinstance(source, Mapping):
                    for key in ("path", "file", "source_path"):
                        _append_scalarish(parts, source.get(key))
    return nfc_fold("\n".join(parts))


def row_matches_text(row: Mapping[str, object], tokens: Sequence[str], *, collection: str) -> bool:
    if not tokens:
        return True
    haystack = _row_haystack(row, collection)
    return all(token in haystack for token in tokens)


def file_row_extension(row: Mapping[str, object]) -> str:
    ext = normalize_extension(row.get("extension"))
    if ext:
        return ext
    name = str(row.get("path") or row.get("name") or "")
    _, suffix = os.path.splitext(name)
    return normalize_extension(suffix)


def combine_predicates(
    *predicates: Callable[[Mapping[str, object]], bool | None] | None,
) -> Callable[[Mapping[str, object]], bool | None] | None:
    """All of ``predicates`` as one: ``None`` (undecided) when none answers ``False`` and one leaves the row undecided."""
    active = [pred for pred in predicates if pred is not None]
    if not active:
        return None
    if len(active) == 1:
        return active[0]

    def combined(row: Mapping[str, object]) -> bool | None:
        verdict: bool | None = True
        for pred in active:
            answer = pred(row)
            if answer is None:
                verdict = None
            elif not answer:
                return False
        return verdict

    return combined


def filter_indexed_rows(
    rows: Sequence[object],
    *,
    collection: str,
    predicate: Callable[[Mapping[str, object]], bool],
    offset: int,
    limit: int,
) -> tuple[list[object], dict[str, object]]:
    page_rows: list[object] = []
    matched = 0
    for index, row in enumerate(rows):
        if not (isinstance(row, Mapping) and predicate(row)):
            continue
        if matched >= offset and (limit <= 0 or len(page_rows) < limit):
            if isinstance(row, dict) and "record_index" in row:
                page_rows.append(dict(row))
            elif isinstance(row, dict):
                page_rows.append({**row, "record_index": index})
            else:
                page_rows.append(row)
        matched += 1
    has_more = (offset + len(page_rows) < matched) if limit > 0 else False
    pagination: dict[str, object] = {
        "collection": collection,
        "offset": offset,
        "limit": limit,
        "returned": len(page_rows),
        "total": matched,
        "matched": matched,
        "next_offset": offset + len(page_rows) if has_more else None,
        "previous_offset": max(0, offset - limit) if offset > 0 and limit > 0 else None,
        "has_more": has_more,
        "filtered": True,
        "scanned": len(rows),
        "truncated": False,
    }
    return page_rows, pagination
