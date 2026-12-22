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
) -> str:
    payload = {
        "case_id": case_id,
        "keywords": [keyword.strip().lower() for keyword in keywords],
        "sources": sorted(sources),
        "metadata": dict(sorted(metadata_filter.items())),
        "review_status": review_status or "",
        "verification_status": verification_status or "",
    }
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()


def encode_case_search_cursor(*, offset: int, scope: str) -> str:
    payload = {
        "version": CASE_SEARCH_CURSOR_VERSION,
        "offset": max(0, int(offset)),
        "scope": scope,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8", "backslashreplace")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_case_search_cursor(cursor: str, *, expected_scope: str) -> int:
    token = cursor.strip()
    if not token:
        return 0
    try:
        padded = token + ("=" * (-len(token) % 4))
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaseDatabaseError("invalid case-search cursor") from exc
    if not isinstance(payload, Mapping) or payload.get("version") != CASE_SEARCH_CURSOR_VERSION:
        raise CaseDatabaseError("invalid case-search cursor version")
    if str(payload.get("scope") or "") != expected_scope:
        raise CaseDatabaseError("case-search cursor does not match the current query")
    offset = optional_int(payload.get("offset"))
    if offset is None or offset < 0:
        raise CaseDatabaseError("invalid case-search cursor offset")
    return offset


def case_search_scan_candidate_limit(limit: int) -> int:
    if limit <= 0:
        return CASE_DB_SEARCH_SCAN_ROW_LIMIT
    requested = max(CASE_DB_SEARCH_MIN_SCAN_ROWS, int(limit) * CASE_DB_SEARCH_SCAN_OVERSAMPLE)
    return min(CASE_DB_SEARCH_SCAN_ROW_LIMIT, requested)
