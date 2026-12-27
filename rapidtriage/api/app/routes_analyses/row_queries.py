"""Filter and sort parameters of an analysis's result rows."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from fastapi import HTTPException

from ....core.carving import SIGNATURE_KINDS
from ....core.carving.allocation import (
    ALLOCATED,
    DELETED,
    UNALLOCATED_CANDIDATE,
    UNKNOWN,
)
from ....core.ntfs_timestamps import MISMATCH_SOURCES
from ..analysis_kinds.cross_case import INDICATOR_KINDS
from ..artifact_sort import SORT_ORDERS
from ..text_filter import combine_predicates, nfc_fold, row_matches_text
from ..triage_flags import FlagQuery

ORDER_ERROR_MESSAGE = "정렬 순서(order)는 asc 또는 desc여야 합니다"


# R3 §3.3 server filters on result-row ``details`` (``GET .../rows``): exact values, Korean 422.
ROW_SOURCES = ("mft", "usn", *MISMATCH_SOURCES, "logfile-transaction", "volume-information")
RECOVERY_METHODS = ("carved", "parsed", "rejected")
DELETION_STATES = (ALLOCATED, DELETED, UNALLOCATED_CANDIDATE, UNKNOWN)
DETAIL_FILTER_MAX_VALUES = 32


def parse_detail_filters(
    source: list[str],
    signature_kind: list[str],
    recovery_method: list[str],
    indicator_kind: Sequence[str] = (),
    deletion_state: Sequence[str] = (),
) -> dict[str, frozenset[str]]:
    """``{details key: allowed values}``; an unknown value is a 422 with a Korean message."""
    filters: dict[str, frozenset[str]] = {}
    for key, label, values, allowed in (
        ("source", "행 출처(source)", source, ROW_SOURCES),
        ("signature_kind", "서명 종류(signature_kind)", signature_kind, SIGNATURE_KINDS),
        ("recovery_method", "복구 방법(recovery_method)", recovery_method, RECOVERY_METHODS),
        ("kind", "지표 종류(indicator_kind)", indicator_kind, INDICATOR_KINDS),
        ("deletion_state", "할당 상태(deletion_state)", deletion_state, DELETION_STATES),
    ):
        wanted = [item.strip() for value in values for item in value.split(",") if item.strip()]
        if not values:
            continue
        if not wanted:
            raise HTTPException(status_code=422, detail=f"{label} 값이 비어 있습니다. 가능한 값: {', '.join(allowed)}")
        if len(wanted) > DETAIL_FILTER_MAX_VALUES:
            raise HTTPException(status_code=422, detail=f"{label} 값은 한 번에 {DETAIL_FILTER_MAX_VALUES}개까지 지정할 수 있습니다")
        unknown = sorted(set(wanted) - set(allowed))
        if unknown:
            raise HTTPException(
                status_code=422,
                detail=f"알 수 없는 {label} 값입니다: {', '.join(unknown[:5])} (가능: {', '.join(allowed)})",
            )
        filters[key] = frozenset(wanted)
    return filters


def parse_in_use_filter(value: str | None) -> bool | None:
    """``in_use=true|false`` (MFT record allocation state of ntfs-meta rows); a bad value is a Korean 422."""
    if value is None:
        return None
    text = value.strip().lower()
    if text in ("true", "false"):
        return text == "true"
    raise HTTPException(
        status_code=422,
        detail=f"in_use 값은 true 또는 false여야 합니다(받은 값: {value.strip()[:32]})",
    )


def detail_row_filter(
    filters: Mapping[str, frozenset[str]], in_use: bool | None = None
) -> Callable[[Mapping[str, object]], bool]:
    """Predicate over a ``<kind>-row`` record: every filtered ``details`` key holds one of its values.

    ``recovery_method`` of carve rows written before R3 (no such key) is
    ``carved``, or ``rejected`` for a ``false-positive-rejected`` row.
    ``in_use`` keeps rows whose ``details.in_use`` is exactly that boolean
    (rows without an allocation state never match). ``source`` of ntfs-meta
    rows written before R3 (no such key) is ``mft``.
    """

    def matches(row: Mapping[str, object]) -> bool:
        raw = row.get("details")
        details: Mapping[str, object] = raw if isinstance(raw, Mapping) else {}
        if in_use is not None and details.get("in_use") is not in_use:
            return False
        for key, values in filters.items():
            value = details.get(key)
            if key == "recovery_method" and value is None and row.get("artifact_type") == "carve-row":
                value = "rejected" if details.get("status") == "false-positive-rejected" else "carved"
            if key == "source" and value is None and row.get("artifact_type") == "ntfs-meta-row":
                value = "mft"
            if str(value or "") not in values:
                return False
        return True

    return matches


def parse_sort_request(sort: str | None, order: str | None) -> tuple[str | None, str | None]:
    """``sort``/``order`` query -> (key, order) like ``GET /artifacts``.

    Unlike ``GET /artifacts``, an invalid ``order`` is a 400 even without
    ``sort`` (plan §3.1: the console never sends a meaningless order).
    """
    sort_key = sort.strip() if sort and sort.strip() else None
    sort_order = (order or "").strip().lower() or None
    if sort_order is not None and sort_order not in SORT_ORDERS:
        raise HTTPException(status_code=400, detail=ORDER_ERROR_MESSAGE)
    if not sort_key:
        return None, None
    head, _, suffix = sort_key.rpartition(":")
    if head and suffix.lower() in SORT_ORDERS:
        sort_key = head
        sort_order = sort_order or suffix.lower()
    sort_order = sort_order or "asc"
    if sort_order not in SORT_ORDERS:
        raise HTTPException(status_code=400, detail=ORDER_ERROR_MESSAGE)
    return sort_key, sort_order


@dataclass(frozen=True)
class AnalysisRowsQuery:
    """The parsed parameters of one ``GET .../rows`` request."""

    offset: int
    limit: int
    path_contains: str | None
    sort_key: str | None
    sort_order: str
    locate: int | None
    flag_query: FlagQuery
    detail_filters: dict[str, frozenset[str]]
    in_use: bool | None
    artifact_types: frozenset[str] | None
    text_tokens: tuple[str, ...] | None

    @property
    def filters_details(self) -> bool:
        return bool(self.detail_filters) or self.in_use is not None

    def row_filter(self, analysis_kind: str) -> Callable[[Mapping[str, object]], bool] | None:
        """The details, type and text filters as one predicate; a row without a type is ``<kind>-row``."""
        types, tokens = self.artifact_types, self.text_tokens
        default_type = nfc_fold(f"{analysis_kind}-row") if analysis_kind else ""
        return combine_predicates(
            detail_row_filter(self.detail_filters, self.in_use) if self.filters_details else None,
            (lambda row: (nfc_fold(row.get("artifact_type")) or default_type) in types) if types else None,
            (lambda row: row_matches_text(row, tokens, collection="analysis")) if tokens else None,
        )
