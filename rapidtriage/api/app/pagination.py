from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from fastapi import HTTPException

from ...core.artifact_profiles import payload_record_count
from ...core.docs.formats import HTML_EXTS, TEXT_EXTS
from .jsonl_records import iter_artifact_records

# WHY: a list request without ``limit`` used to return the whole output (a 200k-row artifact listing is
# hundreds of MB); the console pages 250 rows (useCollectionQuery PAGE_SIZE) and never asks for more than 1000.
DEFAULT_PAGE_LIMIT = 250
MAX_PAGE_LIMIT = 1000


def paginate_payload(
    payload: dict[str, object],
    collection_name: str,
    *,
    offset: int,
    limit: int,
    cursor: str | None = None,
    omit_fields: tuple[str, ...] = (),
    row_window: Callable[[int, int], list[object]] | None = None,
    window_total: int | None = None,
) -> dict[str, object]:
    """Page ``payload[collection_name]``.

    ``row_window(offset, limit)`` with ``window_total`` pages a collection
    that is not held inline (e.g. a JSONL-backed artifacts output streaming
    from ``records_path``).
    """
    if limit <= 0:
        return payload
    if cursor:
        offset = decode_pagination_cursor(cursor)
    windowed = row_window is not None and window_total is not None
    rows = payload.get(collection_name)
    if not isinstance(rows, list):
        rows = []
    total = int(window_total) if windowed else len(rows)
    end = min(offset + limit, total)
    returned = max(0, end - offset)
    has_more = end < total
    page = dict(payload)
    for field in omit_fields:
        if field in page:
            page[field] = [] if isinstance(page[field], list) else None
    if omit_fields:
        page["omitted_fields"] = list(omit_fields)
    page[collection_name] = row_window(offset, max(0, end - offset)) if windowed else rows[offset:end]
    page["pagination"] = {
        "collection": collection_name,
        "offset": offset,
        "limit": limit,
        "returned": returned,
        "total": total,
        "next_offset": end if has_more else None,
        "previous_offset": max(0, offset - limit) if offset > 0 else None,
        "cursor": encode_pagination_cursor(offset),
        "next_cursor": encode_pagination_cursor(end) if has_more else None,
        "previous_cursor": encode_pagination_cursor(max(0, offset - limit)) if offset > 0 else None,
        "has_more": has_more,
    }
    return page


def encode_pagination_cursor(offset: int) -> str:
    return f"offset:{max(0, int(offset))}"


def decode_pagination_cursor(cursor: str) -> int:
    text = str(cursor or "").strip()
    if not text:
        return 0
    if text.startswith("offset:"):
        text = text.split(":", 1)[1]
    try:
        return max(0, int(text))
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid pagination cursor")


def paginate_artifact_output(
    payload: dict[str, object],
    *,
    payload_path: Path | str,
    offset: int,
    limit: int,
    cursor: str | None = None,
) -> dict[str, object]:
    """Page a per-kind artifacts output, streaming JSONL-backed rows.

    Run outputs keep only a row preview inline and the full row stream in
    ``records_path``; pages are read straight from that JSONL (rows are
    ``artifact_type_profiles``-expanded, numbered by ``jsonl_records``) with
    ``total = record_count``.
    Inline payloads page as before.
    """
    if limit <= 0 or not (payload.get("records_path") or payload.get("records_file")):
        page = paginate_payload(payload, "artifacts", offset=offset, limit=limit, cursor=cursor)
        page = dict(page)
        pagination = page.get("pagination") if limit > 0 else None
        start = int(pagination["offset"]) if isinstance(pagination, dict) else 0
        rows = page.get("artifacts")
        if isinstance(rows, list):
            page["artifacts"] = with_record_index(rows, start)
        return page

    def window(start: int, count: int) -> list[object]:
        return [
            {**row, "record_index": index}
            for index, row in iter_artifact_records(payload, payload_path=payload_path, start=start, limit=count)
        ]

    return paginate_payload(
        payload,
        "artifacts",
        offset=offset,
        limit=limit,
        cursor=cursor,
        row_window=window,
        window_total=payload_record_count(payload),
    )


def with_record_index(rows: Iterable[object], start: int) -> list[object]:
    """Copy rows adding ``record_index`` (original 0-based record number).

    Rows may be shared with the output cache, so they are copied, not mutated.
    """
    return [
        {**row, "record_index": start + position} if isinstance(row, dict) else row
        for position, row in enumerate(rows)
    ]


def _doc_is_matched(row: object, result_paths: frozenset[str]) -> bool:
    """``matched`` of a docs candidate (pre-r1 rows: membership in ``results``)."""
    if not isinstance(row, Mapping):
        return False
    value = row.get("matched")
    if isinstance(value, bool):
        return value
    return str(row.get("path") or "") in result_paths


DOCS_MATCHED_REQUIRES_ALL = "matched=0 필터는 all=1이 필요합니다 (기본 목록은 키워드 적중 results만 반환합니다)"


_PLAIN_KINDS = TEXT_EXTS - {"csv", "tsv"}
_PAGE_KINDS = HTML_EXTS | {"csv", "tsv"}


def _reading_rank(row: object) -> int:
    kind = str(row.get("kind") or "").lower() if isinstance(row, Mapping) else ""
    return 2 if kind in _PLAIN_KINDS else 1 if kind in _PAGE_KINDS else 0


def docs_page(
    payload: Mapping[str, object],
    *,
    all_candidates: bool = False,
    matched: bool | None = None,
    documents_first: bool = False,
    offset: int,
    limit: int,
    cursor: str | None = None,
) -> dict[str, object]:
    """``/docs`` page.

    Default (``all_candidates=False``): pages ``results`` (the keyword hits)
    exactly as before r1, so existing clients keep working; ``matched=True``
    is the same view and ``matched=False`` raises ``ValueError`` (needs
    ``all=1``). ``all_candidates=True``: pages ``candidates`` (every document
    the docs step saw, each with ``record_index`` = position in the docs
    output ``candidates``, ``matched`` and ``text_status``), optionally
    filtered by ``matched``; ``documents_first`` puts written documents and mail
    before tables and pages, and those before text and log files, each the
    newest first. Every view reports ``candidate_count`` and
    ``matched_count``.
    """
    candidates = payload.get("candidates")
    candidates = candidates if isinstance(candidates, list) else []
    results = payload.get("results")
    results = results if isinstance(results, list) else []
    counts = {"candidate_count": len(candidates), "matched_count": len(results)}
    if not all_candidates:
        if matched is False:
            raise ValueError(DOCS_MATCHED_REQUIRES_ALL)
        page = dict(paginate_payload(dict(payload), "results", offset=offset, limit=limit, cursor=cursor, omit_fields=("candidates", "manifest")))
        page.update(counts)
        return page
    result_paths = frozenset(str(row.get("path") or "") for row in results if isinstance(row, Mapping))
    indexed = [
        {**row, "record_index": index} if isinstance(row, dict) else row
        for index, row in enumerate(candidates)
        if matched is None or _doc_is_matched(row, result_paths) == matched
    ]
    if documents_first:
        indexed.sort(key=lambda row: str(row.get("modified_at") or "") if isinstance(row, Mapping) else "", reverse=True)
        indexed.sort(key=_reading_rank)
    view = {**payload, "candidates": indexed}
    if limit <= 0:
        view.update(counts)
        return view
    page = dict(paginate_payload(view, "candidates", offset=offset, limit=limit, cursor=cursor, omit_fields=("results", "manifest")))
    page.update(counts)
    return page
