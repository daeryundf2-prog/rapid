"""Case search paging cursors and scan limits."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping, Sequence

from ..base import CaseDatabaseError
from ..constants import (
    CASE_DB_SEARCH_MIN_SCAN_ROWS,
    CASE_DB_SEARCH_SCAN_OVERSAMPLE,
    CASE_DB_SEARCH_SCAN_ROW_LIMIT,
    CASE_SEARCH_CURSOR_VERSION,
)
from ..helpers import optional_int


def case_search_source_requested(source_filter: set[str], *sources: str) -> bool:
    return not source_filter or any(source in source_filter for source in sources)


def case_search_cursor_scope(
    *,
    case_id: str,
    keywords: Sequence[str],
    sources: set[str],
    metadata_filter: Mapping[str, str],
    review_status: str | None,
    verification_status: str | None,
    review_revision: int | None = None,
) -> str:
    payload = {
        "case_id": case_id,
        "keywords": [keyword.strip().lower() for keyword in keywords],
        "sources": sorted(sources),
        "metadata": dict(sorted(metadata_filter.items())),
        "review_status": review_status or "",
        "verification_status": verification_status or "",
    }
    if review_revision is not None:
        payload["review_revision"] = review_revision
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()


def encode_case_search_cursor(*, offset: int, scope: str, scan_candidate_limit: int) -> str:
    payload = {
        "version": CASE_SEARCH_CURSOR_VERSION,
        "offset": max(0, int(offset)),
        "scope": scope,
        "scan_candidate_limit": int(scan_candidate_limit),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8", "backslashreplace")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_case_search_cursor(cursor: str, *, expected_scope: str) -> tuple[int, int | None]:
    """``(offset, scan candidate limit)``; the limit is the first page's, so every page of a search reads the same rows
    (``None``: a cursor issued before it was kept)."""
    token = cursor.strip()
    if not token:
        return 0, None
    try:
        padded = token + ("=" * (-len(token) % 4))
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaseDatabaseError("invalid case-search cursor") from exc
    if not isinstance(payload, Mapping) or payload.get("version") != CASE_SEARCH_CURSOR_VERSION:
        raise CaseDatabaseError("invalid case-search cursor version")
    if str(payload.get("scope") or "") != expected_scope:
        raise CaseDatabaseError("case-search cursor does not match the current query or review state. 처음부터 다시 검색하세요.")
    offset = optional_int(payload.get("offset"))
    if offset is None or offset < 0:
        raise CaseDatabaseError("invalid case-search cursor offset")
    scan_candidate_limit: int | None = None
    if "scan_candidate_limit" in payload:
        scan_candidate_limit = optional_int(payload.get("scan_candidate_limit"))
        if scan_candidate_limit is None or not 0 < scan_candidate_limit <= CASE_DB_SEARCH_SCAN_ROW_LIMIT:
            raise CaseDatabaseError("invalid case-search cursor scan limit")
    return offset, scan_candidate_limit


def case_search_scan_candidate_limit(limit: int) -> int:
    if limit <= 0:
        return CASE_DB_SEARCH_SCAN_ROW_LIMIT
    requested = max(CASE_DB_SEARCH_MIN_SCAN_ROWS, int(limit) * CASE_DB_SEARCH_SCAN_OVERSAMPLE)
    return min(CASE_DB_SEARCH_SCAN_ROW_LIMIT, requested)
