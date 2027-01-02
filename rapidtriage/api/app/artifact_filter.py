"""Streaming path / artifact_type / channel / record-field filter for per-kind artifact outputs (``GET /api/runs/{id}/artifacts``)."""

from __future__ import annotations

import logging
import os
import re
import sys
import threading
from array import array
from bisect import bisect_left
from collections import OrderedDict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import Path

from ...core.artifact_profiles import payload_record_count
from ...core.client_waiting import raise_if_client_gone
from ...core.eventlog_channels import GROUP_LABELS, ChannelFilter
from ...core.json_stream import iter_jsonl_bytes
from .json_rows import (
    JsonRowIndex,
    LazyRows,
    PrefetchedRows,
    Revision,
    file_revision,
    open_file_revision,
)
from .jsonl_records import (
    expand_row,
    iter_artifact_records,
    iter_jsonl_records,
    jsonl_records_path,
    parse_record_line,
    payload_profiles,
)
from .text_filter import nfc_fold

LOGGER = logging.getLogger(__name__)

ARTIFACT_PATH_FILTER_SCAN_CAP = 2_000_000
# Rows scanned per request by the all-kinds ``artifact_type=`` pager.
CROSS_KIND_SCAN_CAP = 200_000
# ``channel=`` (event-log channel, exact match on ``details.channel``) bounds.
MAX_CHANNEL_VALUES = 256
MAX_CHANNEL_CHARS = 256


def normalize_channel_filter(values: Collection[str], groups: Collection[str] = ()) -> ChannelFilter | None:
    """Validated ``channel=`` / ``channel_group=`` values (``None`` without any); ``ValueError`` with a Korean message.

    A ``channel`` value is one exact channel name (``Security``,
    ``Microsoft-Windows-PowerShell/Operational``): non-empty after trimming,
    at most ``MAX_CHANNEL_CHARS`` characters, no control characters; at most
    ``MAX_CHANNEL_VALUES`` values per request. A ``channel_group`` value is a
    group id of ``core.eventlog_channels`` (``security`` ... ``other``,
    ``none``, ``services``).
    """
    wanted_groups: list[str] = []
    for value in groups:
        text = str(value).strip()
        if text not in GROUP_LABELS:
            known = ", ".join(sorted(GROUP_LABELS))
            raise ValueError(f"channel_group 값 '{text[:64]}'을(를) 알 수 없습니다. 다음 중 하나: {known}")
        wanted_groups.append(text)
    cleaned: list[str] = []
    for value in values:
        text = str(value).strip()
        if not text:
            raise ValueError("channel 값이 비어 있습니다. 채널 이름을 정확히 지정하세요(예: Security)")
        if len(text) > MAX_CHANNEL_CHARS:
            raise ValueError(f"channel 값은 {MAX_CHANNEL_CHARS}자 이하여야 합니다")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
            raise ValueError("channel 값에 제어 문자를 쓸 수 없습니다")
        cleaned.append(text)
    if len(set(cleaned)) > MAX_CHANNEL_VALUES:
        raise ValueError(f"channel 값은 요청당 {MAX_CHANNEL_VALUES}개 이하여야 합니다")
    channel_filter = ChannelFilter(frozenset(cleaned), frozenset(wanted_groups))
    return channel_filter or None


def as_channel_filter(channels: ChannelFilter | Collection[str] | None) -> ChannelFilter | None:
    if isinstance(channels, ChannelFilter):
        return channels or None
    return ChannelFilter(frozenset(channels)) if channels else None


# Exact record-field filters of ``GET /artifacts`` (r2 console fix M2): query
# parameter -> the record field it matches (``details.<field>``, else the row's
# top-level field). ``browser=ie-edge-legacy`` pages the WebCacheV01 rows,
# ``service=teams`` one desktop messenger app; the event-log record fields
# (D26 #5) page e.g. ``event_id=1102`` or ``evtx_record_state=slack-recovered``.
RECORD_FIELD_FILTERS: tuple[str, ...] = (
    "browser",
    "service",
    "event_id",
    "record_id",
    "evtx_record_state",
    "logon_type",
    "provider_name",
    "user_name",
)
FIELD_FILTER_MAX_VALUES = 32
FIELD_FILTER_MAX_LENGTH = 200
FieldFilters = Mapping[str, frozenset[str]]


def parse_field_filters(values: Mapping[str, Sequence[str]]) -> dict[str, frozenset[str]] | None:
    """``{"browser": [...], "service": [...]}`` query values -> exact-match sets (``None`` when none).

    Raises :class:`ValueError` with a Korean message (the route answers 422)
    for an empty value, a control character, an over-long value or too many values.
    """
    parsed: dict[str, frozenset[str]] = {}
    for field, raw_values in values.items():
        if field not in RECORD_FIELD_FILTERS:
            raise ValueError(f"지원하지 않는 필드 필터입니다: {field}")
        cleaned: list[str] = []
        for raw in raw_values:
            value = str(raw).strip()
            if not value:
                raise ValueError(f"{field} 값이 비어 있습니다. 정확한 값을 지정하세요")
            if len(value) > FIELD_FILTER_MAX_LENGTH:
                raise ValueError(f"{field} 값이 너무 깁니다(최대 {FIELD_FILTER_MAX_LENGTH}자)")
            if any(ord(char) < 32 for char in value):
                raise ValueError(f"{field} 값에 제어 문자가 있습니다")
            cleaned.append(value)
        if len(cleaned) > FIELD_FILTER_MAX_VALUES:
            raise ValueError(f"{field} 값은 최대 {FIELD_FILTER_MAX_VALUES}개까지 지정할 수 있습니다")
        if cleaned:
            parsed[field] = frozenset(cleaned)
    return parsed or None


def record_field_value(row: Mapping[str, object], field: str) -> str:
    """``details.<field>`` of a row (string form), else its top-level ``field``."""
    details = row.get("details")
    if isinstance(details, Mapping) and details.get(field) not in (None, ""):
        return str(details.get(field))
    value = row.get(field)
    return "" if value is None else str(value)


def field_matching_records(
    payload: dict[str, object],
    *,
    payload_path: Path,
    fields: FieldFilters | None,
    scan_cap: int = ARTIFACT_PATH_FILTER_SCAN_CAP,
    row_filter: Callable[[Mapping[str, object]], bool | None] | None = None,
    truncation: dict[str, int] | None = None,
    undecided: set[int] | None = None,
) -> set[int]:
    """Record indices whose fields match ``fields`` and ``row_filter`` (the sorted pager narrows to them).

    ``truncation["truncated"]`` is set when more than ``scan_cap`` rows exist: later matches are not included.
    ``truncation["unreadable_rows"]`` counts the recorded rows a scan to the end did not find.
    ``undecided`` takes the records ``row_filter`` leaves undecided (``row_conditions``: the row's unknown time zone).
    """
    matches = row_matcher("", None, None, fields, row_filter)
    found: set[int] = set()
    count = 0
    for record_index, row in iter_artifact_records(payload, payload_path=payload_path):
        if count >= scan_cap:
            if truncation is not None:
                truncation["truncated"] = True
            return found
        count += 1
        verdict = matches(row)
        if verdict:
            found.add(record_index)
        elif verdict is None and undecided is not None:
            undecided.add(record_index)
    if truncation is not None and count < payload_record_count(payload):
        truncation["unreadable_rows"] = payload_record_count(payload) - count
    return found


def mark_unreadable_rows(page: Mapping[str, object], unreadable: int) -> None:
    """Record on a page that ``unreadable`` recorded rows of its kind are missing: a filtered count is no total then."""
    pagination = page.get("pagination")
    if unreadable > 0 and isinstance(pagination, dict):
        pagination.update(unreadable_rows=unreadable, truncated=True)
        if pagination.get("filtered"):
            pagination["total"] = None


def filter_artifact_page(
    payload: dict[str, object],
    *,
    payload_path: Path,
    path_contains: str | None,
    offset: int,
    limit: int,
    scan_cap: int = ARTIFACT_PATH_FILTER_SCAN_CAP,
    rows_source: Iterable[tuple[int, dict[str, object]]] | None = None,
    artifact_types: Collection[str] | None = None,
    record_limit: int | None = None,
    channels: ChannelFilter | Collection[str] | None = None,
    fields: FieldFilters | None = None,
    row_filter: Callable[[Mapping[str, object]], bool | None] | None = None,
    match_cache_key: tuple[object, ...] | None = None,
) -> dict[str, object]:
    """Page only rows whose ``path`` contains ``path_contains`` (NFC, case-insensitive),
    when ``artifact_types`` is given, whose ``artifact_type`` is one of them,
    when ``channels`` is given, that match it (exact ``details.channel``
    names and/or channel groups, see :class:`ChannelFilter`), with
    ``fields``, whose record fields equal one of the given values, and, with
    ``row_filter``, that predicate holds (analysis ``details`` filters).
    Filter kinds AND together; values within one kind OR.

    Streams the kind's rows; ``offset`` counts matches. Stops after ``limit``
    matches plus one lookahead row, or after ``scan_cap`` scanned rows
    (``truncated``: the total is then unknown and ``scanned`` reports the cost).
    ``time_undecided_rows`` counts the rows ``row_filter`` left undecided, up to where the scan stopped.
    ``rows_source`` yields ``(record_index, row)`` in another order (server
    sort); by default rows stream in JSONL order, records ``0..record_limit-1``
    only when ``record_limit`` is given. Every returned row carries its
    original ``record_index``.

    ``match_cache_key`` (a JSONL-backed kind in record order; it must name the kind payload's
    revision and every filter; :func:`kind_matches` adds the JSONL file's own revision): the
    first request scans the whole kind once and keeps the matching records' byte offsets; later
    pages read only their own rows. The page is the one the streaming scan returns (same
    ``scanned`` / ``truncated``); when the JSONL changed since the scan it is streamed again.
    """
    needle = nfc_fold(path_contains) if path_contains else ""
    wanted_types = frozenset(artifact_types) if artifact_types else None
    wanted_channels = as_channel_filter(channels)
    matches = row_matcher(needle, wanted_types, wanted_channels, fields, row_filter)
    describe = {"path_contains": path_contains, "wanted_types": wanted_types, "wanted_channels": wanted_channels, "fields": fields}
    records_path = jsonl_records_path(payload, payload_path)
    if match_cache_key is not None and rows_source is None and record_limit is None and records_path is not None:
        found = kind_matches(match_cache_key, records_path, payload_profiles(payload), matches, scan_cap)
        if found is not None:
            stop = offset + limit
            has_more = len(found.records) > stop
            window = range(offset, min(stop, len(found.records)))
            found_rows = found.read(records_path, window)
            if found_rows is not None:
                return _filter_page(
                    payload,
                    [{**row, "record_index": found.records[i]} for i, row in zip(window, found_rows)],
                    offset=offset,
                    limit=limit,
                    matched=len(found.records),
                    has_more=has_more,
                    exhausted=not has_more,
                    scanned=found.ordinals[stop] if has_more else found.scanned,
                    whole_kind=True,
                    undecided=len(found.undecided),
                    **describe,
                )
    rows: list[object] = []
    matched = 0
    scanned = 0
    undecided = 0
    has_more = False
    exhausted = True
    whole_kind = rows_source is None
    if rows_source is None:
        rows_source = iter_artifact_records(payload, payload_path=payload_path, limit=record_limit)
    for record_index, row in rows_source:
        if scanned >= scan_cap:
            # Checked before scanning the next row (like ``filter_across_kinds``):
            # a scan that ends exactly at the cap is complete, not truncated.
            exhausted = False
            break
        raise_if_client_gone()
        scanned += 1
        verdict = matches(row)
        undecided += verdict is None
        if verdict:
            if matched >= offset + limit:
                has_more = True
                exhausted = False
                break
            if matched >= offset:
                rows.append({**row, "record_index": record_index})
            matched += 1
    return _filter_page(
        payload,
        rows,
        offset=offset,
        limit=limit,
        matched=matched,
        has_more=has_more,
        exhausted=exhausted,
        scanned=scanned,
        whole_kind=whole_kind,
        undecided=undecided,
        **describe,
    )


@dataclass(frozen=True)
class KindMatches:
    """Matching records of one filtered kind, in record order, of one JSONL file revision."""

    records: array  # record_index of each match
    offsets: array  # byte offset of its JSONL line
    ordinals: array  # rows scanned up to and including it (the streaming scan's ``scanned``)
    scanned: int  # rows of the whole kind
    revision: Revision  # the JSONL file the offsets belong to
    profiles: Mapping[str, Mapping[str, object]] | None = None
    engine: str = "python"
    # WHY: record_index of each evidence row the matcher left undecided.
    undecided: array = dataclass_field(default_factory=lambda: array("q"))

    def read(self, records_path: Path, window: range) -> list[dict[str, object]] | None:
        """The matches at ``window``; ``None`` when the JSONL is no longer the scanned revision."""
        rows: list[dict[str, object]] = []
        with open(records_path, "rb") as handle:
            if file_revision(os.fstat(handle.fileno())) != self.revision:
                return None
            for position in window:
                handle.seek(self.offsets[position])
                row = parse_record_line(next(iter_jsonl_bytes(handle), b"").strip(), path=records_path, line_number=0)
                if row is None:
                    return None
                rows.append(expand_row(row, self.profiles))
        return rows


KIND_MATCH_CACHE_SIZE = 32
# Matches kept across all entries (three int64 each, ~96 MB); a kind with more is not cached.
KIND_MATCH_CACHE_MAX_MATCHES = 4_000_000
_KIND_MATCHES: OrderedDict[tuple[object, ...], KindMatches | None] = OrderedDict()
_KIND_MATCH_LOCK = threading.Lock()


@dataclass(frozen=True)
class _PathRowMatcher:
    """The path and row conditions used by both implementations of a whole-kind scan."""

    needle: str
    row_filter: Callable[[Mapping[str, object]], bool | None] | None

    def __call__(self, row: Mapping[str, object]) -> bool | None:
        if self.needle and self.needle not in nfc_fold(row.get("path") or row.get("source_path")):
            return False
        return self.row_filter is None or self.row_filter(row)


def _open_native_filter_scan(
    records_path: Path,
    profiles: Mapping[str, Mapping[str, object]] | None,
    matches: Callable[[Mapping[str, object]], bool | None],
):
    from .viewer_scan import native_scanner

    if type(matches) is not _PathRowMatcher:
        return None
    needle, row_filter = matches.needle, matches.row_filter
    # WHY: the native FilterScan (rowscan/filter.rs utc_micros) reads offset-free timestamp text as UTC and decides
    # the row without its zone label, so a local-unknown wall clock would pass from/to; row conditions stay in Python.
    if not needle or not needle.isascii() or row_filter is not None:
        return None
    module = native_scanner(for_filter=True)
    if module is None:
        return None
    specs = {}
    for name, profile in (profiles or {}).items():
        if not isinstance(name, str) or not isinstance(profile, Mapping):
            continue
        # WHY: an evidence record with a code outside its list has no native form; Python expands it.
        codes = profile.get("codes")
        lengths = {k: len(v) for k, v in codes.items() if isinstance(v, list)} if isinstance(codes, Mapping) else {}
        specs[name] = (lengths, False)
    try:
        return module.FilterScan(records_path, needle, (), specs)
    except (OSError, TypeError, UnicodeEncodeError):
        return None


def kind_matches(
    key: tuple[object, ...],
    records_path: Path,
    profiles: Mapping[str, Mapping[str, object]] | None,
    matches: Callable[[Mapping[str, object]], bool | None],
    scan_cap: int,
) -> KindMatches | None:
    """Cached matches of one kind under ``key`` + the JSONL revision (``None``: the kind has more than
    ``scan_cap`` rows, more matches than the cache keeps, or the file changed during the scan)."""
    try:
        revision = open_file_revision(records_path)
    except FileNotFoundError:
        return None
    key = (*key, revision)
    with _KIND_MATCH_LOCK:
        if key in _KIND_MATCHES:
            _KIND_MATCHES.move_to_end(key)
            return _KIND_MATCHES[key]
    records, offsets, ordinals, undecided = array("q"), array("q"), array("q"), array("q")
    scanned = 0
    found: KindMatches | None = None
    scan = _open_native_filter_scan(records_path, profiles, matches)
    engine = "python" if scan is None else "rust"

    def resume(index: int) -> Iterator[tuple[int, int, dict[str, object] | None, int]]:
        nonlocal engine
        engine = "mixed" if index else "python"
        return iter_jsonl_records(records_path, start=index)

    def rows() -> Iterator[tuple[int, int, bool | dict[str, object] | None, int]]:
        if scan is None:
            yield from iter_jsonl_records(records_path)
            return
        index = 0
        while True:
            try:
                # One valid lookahead distinguishes an exact fit from a truncated index.
                budget = max(1, min(scan_cap - scanned + 1, sys.maxsize))
                done, batch = scan.next_batch(budget)
            except OSError:
                # PyO3's I/O exception can lose the platform errno and filename.
                # Retry from the first record the scanner hasn't yielded.
                yield from resume(index)
                return
            for offset, line_number, value in batch:
                if isinstance(value, bytes):
                    if b"\r" in value:
                        yield from resume(index)
                        return
                    value = parse_record_line(value, path=records_path, line_number=line_number)
                yield index, offset, value, line_number
                index += 1
            if done:
                return

    for index, offset, row, _line in rows():
        if row is None:
            continue
        if scanned >= scan_cap:
            break  # the streaming scan would stop here (truncated): not cacheable
        raise_if_client_gone()
        scanned += 1
        matched = row if isinstance(row, bool) else matches(expand_row(row, profiles))
        if matched or matched is None:
            if len(records) + len(undecided) >= KIND_MATCH_CACHE_MAX_MATCHES:
                return None
            if matched is None:
                undecided.append(index)
                continue
            records.append(index)
            offsets.append(offset)
            ordinals.append(scanned)
    else:
        found = KindMatches(records, offsets, ordinals, scanned, revision, profiles, engine, undecided)
    try:
        if open_file_revision(records_path) != revision:
            return None  # rewritten while scanned: neither cached nor used
    except OSError:
        return None
    with _KIND_MATCH_LOCK:
        _KIND_MATCHES[key] = found
        total = sum(len(item.records) + len(item.undecided) for item in _KIND_MATCHES.values() if item is not None)
        while len(_KIND_MATCHES) > 1 and (len(_KIND_MATCHES) > KIND_MATCH_CACHE_SIZE or total > KIND_MATCH_CACHE_MAX_MATCHES):
            _evicted, dropped = _KIND_MATCHES.popitem(last=False)
            total -= len(dropped.records) + len(dropped.undecided) if dropped is not None else 0
    return found


def _filter_page(
    payload: Mapping[str, object],
    rows: list[object],
    *,
    offset: int,
    limit: int,
    matched: int,
    has_more: bool,
    exhausted: bool,
    scanned: int,
    whole_kind: bool,
    path_contains: str | None,
    wanted_types: frozenset[str] | None,
    wanted_channels: ChannelFilter | None,
    fields: FieldFilters | None,
    undecided: int = 0,
) -> dict[str, object]:
    end = offset + len(rows)
    # WHY: a cut JSONL holds fewer rows than its output recorded; what they held is unknown, so no exact total.
    unreadable = max(0, payload_record_count(payload) - scanned) if exhausted and whole_kind else 0
    page = dict(payload)
    page["artifacts"] = rows
    page["pagination"] = {
        "collection": "artifacts",
        "offset": offset,
        "limit": limit,
        "returned": len(rows),
        "total": matched if exhausted and not unreadable else None,
        "next_offset": end if has_more else None,
        "previous_offset": max(0, offset - limit) if offset > 0 else None,
        "has_more": has_more,
        "filtered": True,
        "path_contains": path_contains or None,
        "artifact_types": sorted(wanted_types) if wanted_types is not None else None,
        **(wanted_channels.describe() if wanted_channels is not None else {}),
        **({"fields": {key: sorted(values) for key, values in fields.items()}} if fields else {}),
        "scanned": scanned,
        "truncated": bool(unreadable) or (not exhausted and not has_more),
        **({"unreadable_rows": unreadable} if unreadable else {}),
        **({"time_undecided_rows": undecided} if undecided else {}),
    }
    return page


def row_matcher(
    needle: str,
    wanted_types: frozenset[str] | None,
    wanted_channels: ChannelFilter | None = None,
    fields: FieldFilters | None = None,
    row_filter: Callable[[Mapping[str, object]], bool | None] | None = None,
):
    """Predicate for the ``path_contains`` (pre-folded ``needle``), ``artifact_type``, channel and exact field filters,
    and ``row_filter`` (row conditions, analysis ``details`` filters) last.

    ``channel`` names match ``details.channel`` exactly; rows without one
    (other kinds, inventory rows) match only the ``none`` channel group.
    """

    path_time = _PathRowMatcher(needle, row_filter)
    if wanted_types is None and wanted_channels is None and not fields:
        return path_time

    def matches(row: Mapping[str, object]) -> bool | None:
        if wanted_types is not None and str(row.get("artifact_type") or "") not in wanted_types:
            return False
        if wanted_channels is not None and not wanted_channels.matches(row):
            return False
        if fields:
            for field, values in fields.items():
                if record_field_value(row, field) not in values:
                    return False
        return path_time(row)

    return matches


def annotate_page_counts(page: dict[str, object], payload: Mapping[str, object], *, filtered: bool) -> dict[str, object]:
    """Uniform count fields of one kind / analysis page (``/artifacts`` and ``/analyses/{id}/rows``).

    * ``record_count`` -- unfiltered row total of the kind;
    * ``matched`` -- rows matching ``path_contains``/``artifact_type``: exact
      when the filter scan reached the end of the kind, ``null`` when it
      stopped early (``truncated`` at the scan cap, or ``has_more`` after the
      page's lookahead row); equals ``record_count`` without a filter.

    ``pagination.scanned``/``truncated`` stay as the filter reports them. ``pagination.unreadable_rows``
    (with ``truncated``) counts recorded rows the file no longer gives: on this page, or in the whole
    kind after a filter scan that reached its end.
    """
    record_count = payload_record_count(payload)
    pagination = page.get("pagination") if isinstance(page.get("pagination"), dict) else None
    if not filtered:
        matched: int | None = record_count
        sort = page.get("sort")
        in_record_order = not isinstance(sort, Mapping) or sort.get("status") == "unsupported"
        if pagination is not None and in_record_order and int(pagination.get("limit") or 0) > 0:
            expected = min(int(pagination["limit"]), max(0, record_count - int(pagination.get("offset") or 0)))
            rows = page.get("artifacts")
            missing = expected - len(rows) if isinstance(rows, list) else 0
            if missing > 0:
                pagination.update(unreadable_rows=missing, truncated=True)
    elif pagination is not None and pagination.get("filtered"):
        total = pagination.get("total")
        matched = int(total) if isinstance(total, int) else None
    else:
        matched = None  # e.g. a sorted page whose index is still building
    page["record_count"] = record_count
    page["matched"] = matched
    if pagination is not None:
        pagination["matched"] = matched
    return page


def parse_cross_kind_after(token: str | None) -> tuple[str, int, int] | None:
    """``<kind>:<record_index>:<matched>`` continuation token -> parts (``None`` when absent).

    Behind it, ``+<rows>`` counts the rows earlier pages could not read and ``~<rows>`` those they left
    undecided (:func:`_carried_count`)."""
    if not token:
        return None
    parts = re.split(r"[+~]", token, maxsplit=1)[0].rsplit(":", 2)
    if len(parts) != 3 or not parts[0] or not parts[1].isdigit() or not parts[2].isdigit():
        raise ValueError("after 값은 <kind>:<record_index>:<matched> 형식(숫자는 0 이상 정수)이어야 합니다")
    return parts[0], int(parts[1]), int(parts[2])


def _carried_count(token: str | None, mark: str) -> int:
    found = re.search(rf"{re.escape(mark)}([0-9]+)(?=[+~]|$)", token or "")
    return int(found.group(1)) if found else 0


def _rows_while_readable(kind: str, rows: Iterable[tuple[int, dict[str, object]]]) -> Iterator[tuple[int, dict[str, object]]]:
    """``rows`` up to where their file cannot be read: the other kinds stay listed, and the page counts the missing rows."""
    try:
        yield from rows
    except OSError as exc:
        LOGGER.warning("rows of artifact kind %s could not be read: %s", kind, exc)


def filter_across_kinds(
    sources: Sequence[tuple[str, dict[str, object], Path]],
    *,
    path_contains: str | None,
    artifact_types: Collection[str] | None,
    offset: int,
    limit: int,
    after: str | None = None,
    scan_cap: int | None = None,
    rows_for: Callable[[str, dict[str, object], Path, int], Iterable[tuple[int, dict[str, object]]]] | None = None,
    recorded_for: Callable[[str, int], int] | None = None,
    extra: Mapping[str, object] | None = None,
    channels: ChannelFilter | Collection[str] | None = None,
    fields: FieldFilters | None = None,
    row_filter: Callable[[Mapping[str, object]], bool | None] | None = None,
) -> dict[str, object]:
    """Page filtered rows across kinds (``sources`` order) as one collection (``row_filter``: row conditions).

    ``rows_for(kind, payload, path, start)`` yields a kind's candidate rows
    from record ``start`` on (default: every record; the flag filter passes
    only flagged rows), ``recorded_for(kind, start)`` how many those are when
    every row is readable; ``extra`` is merged into ``cross_kind``.

    Without ``after`` the first ``offset`` matches are skipped (rescanning
    from the first kind); ``after`` (the previous page's ``next_after``)
    resumes right behind the last consumed row instead, so deep pages stay
    within ``scan_cap`` scanned rows per request. Returns
    ``{"artifacts": {kind: {artifacts, record_count}}, "cross_kind": {...}}``;
    ``cross_kind.order`` lists ``[kind, record_index]`` in page order.
    """
    scan_cap = CROSS_KIND_SCAN_CAP if scan_cap is None else scan_cap
    needle = nfc_fold(path_contains) if path_contains else ""
    wanted_types = frozenset(artifact_types) if artifact_types else None
    wanted_channels = as_channel_filter(channels)
    matches = row_matcher(needle, wanted_types, wanted_channels, fields, row_filter)
    kinds = [kind for kind, _payload, _path in sources]
    resume = parse_cross_kind_after(after)
    start_pos, start_index, matched = 0, 0, 0
    skip_until = offset
    if resume is not None:
        if resume[0] not in kinds:
            raise ValueError(f"after 값이 이 요청에 없는 종류를 가리킵니다: {resume[0]}")
        start_pos, start_index, matched = kinds.index(resume[0]), resume[1] + 1, resume[2]
        skip_until = matched
    base = skip_until
    rows_by_kind: dict[str, list[object]] = {kind: [] for kind in kinds}
    order: list[list[object]] = []
    scanned = 0
    has_more = False
    exhausted = True
    last: tuple[str, int] | None = None
    unread_before = _carried_count(after, "+")
    undecided = _carried_count(after, "~")
    unread_kinds: dict[str, int] = {}
    skipped = 0
    for position in range(start_pos, len(sources)):
        kind, payload, payload_path = sources[position]
        first = start_index if position == start_pos else 0

        def recorded_from(start: int, kind: str = kind, payload: Mapping[str, object] = payload) -> int:
            return max(0, payload_record_count(payload) - start) if recorded_for is None else recorded_for(kind, start)

        kind_rows = _rows_while_readable(
            kind,
            rows_for(kind, payload, payload_path, first)
            if rows_for is not None
            else iter_artifact_records(payload, payload_path=payload_path, start=first),
        )
        scanned_before = scanned
        consumed = 0
        for record_index, row in kind_rows:
            if scanned >= scan_cap:
                exhausted = False
                break
            raise_if_client_gone()
            scanned += 1
            verdict = matches(row)
            undecided += verdict is None
            if verdict:
                if len(order) >= limit:
                    has_more, exhausted = True, False
                    break
                if matched >= skip_until:
                    rows_by_kind[kind].append({**row, "record_index": record_index})
                    order.append([kind, record_index])
                matched += 1
            last = (kind, record_index)
            consumed = scanned - scanned_before
        if consumed and last is not None:
            skipped = max(0, recorded_from(first) - recorded_from(last[1] + 1) - consumed)
        if not exhausted:
            break
        unread_kinds[kind] = max(0, recorded_from(first) - (scanned - scanned_before))
    unreadable = unread_before + sum(unread_kinds.values())
    # WHY: the next page goes on behind the last evidence row; it counts the rest of that kind itself.
    passed = unreadable - unread_kinds.get(last[0] if last is not None else "", 0) + skipped
    next_after = None
    if not exhausted and last is not None:
        next_after = f"{last[0]}:{last[1]}:{matched}{f'+{passed}' if passed else ''}{f'~{undecided}' if undecided else ''}"
    if not exhausted and last is None and resume is not None:
        next_after = after
    record_count = sum(payload_record_count(payload) for _kind, payload, _path in sources)
    # WHY: evidence: the flag set names every flagged row, so their number is known before the last page is read.
    counted = (
        sum(recorded_for(kind, 0) for kind in kinds)
        if recorded_for is not None and not (needle or wanted_types or wanted_channels or fields or row_filter)
        else None
    )
    return {
        "artifacts": {
            kind: {"artifacts": rows_by_kind[kind], "record_count": payload_record_count(payload)}
            for kind, payload, _path in sources
        },
        "cross_kind": {
            "collection": "artifacts",
            "kinds": kinds,
            "offset": base,
            "limit": limit,
            "returned": len(order),
            "order": order,
            "record_count": record_count,
            "matched": None if unreadable else matched if exhausted else counted,
            "has_more": has_more or not exhausted,
            "next_offset": base + len(order) if not exhausted else None,
            "next_after": next_after,
            "path_contains": path_contains or None,
            "artifact_types": sorted(wanted_types) if wanted_types is not None else None,
            **(wanted_channels.describe() if wanted_channels is not None else {}),
            **({"fields": {key: sorted(values) for key, values in fields.items()}} if fields else {}),
            "scanned": scanned,
            "truncated": not has_more and (bool(unreadable) or not exhausted),
            **({"unreadable_rows": unreadable} if unreadable else {}),
            **({"time_undecided_rows": undecided} if undecided else {}),
            **dict(extra or {}),
        },
    }


# Row collections of the files output: ``candidates`` (selected categories)
# and ``inventory`` (every other scanned file, parser-quality r2).
FILES_COLLECTIONS = ("candidates", "inventory")
FILES_OTHER_CATEGORY = "other"


def file_row_categories(row: object, collection: str) -> list[str]:
    """``categories`` of a files row; an inventory row without any counts as ``other``
    (the files summary's ``inventory_category_counts`` uses the same rule)."""
    values = row.get("categories") if isinstance(row, Mapping) else None
    if isinstance(values, list) and values:
        return [str(item) for item in values]
    if collection == "inventory" and isinstance(row, Mapping):
        return [FILES_OTHER_CATEGORY]
    return []


def files_page_base(payload: Mapping[str, object], collection: str) -> dict[str, object]:
    """``payload`` without the row collections, plus ``collection`` (never both lists)."""
    page = {key: value for key, value in payload.items() if key not in FILES_COLLECTIONS}
    rows = payload.get(collection)
    page[collection] = rows if isinstance(rows, list) else []
    return page


def filter_files_by_category(
    payload: Mapping[str, object],
    categories: Collection[str],
    *,
    offset: int,
    limit: int,
    collection: str = "candidates",
    scan_cap: int = ARTIFACT_PATH_FILTER_SCAN_CAP,
    row_filter: Callable[[Mapping[str, object]], bool | None] | None = None,
    rows: Sequence[object] | None = None,
) -> dict[str, object]:
    """Files page of ``collection`` rows whose ``categories`` intersect ``categories``
    (no ``categories``: every row) and, with ``row_filter``, that pass it (row conditions).
    ``rows`` replaces ``payload[collection]`` (rows already joined with NTFS times).

    ``collection`` is ``candidates`` (default) or ``inventory``. The rows are
    already in memory, so the scan runs to the end (or ``scan_cap``) and
    ``matched`` is exact unless ``truncated``. ``limit=0`` returns every
    match. Rows carry ``record_index`` = their position in that collection of
    the files output (locator ``/<collection>/<record_index>``). The page
    holds only ``collection``'s rows (the other list is dropped).
    """
    wanted = frozenset(categories)
    source: Sequence[object] = rows if rows is not None else (payload.get(collection) if isinstance(payload.get(collection), list) else [])  # type: ignore[assignment]
    page_rows: list[object] = []
    matched = 0
    scanned = 0
    undecided = 0
    exhausted = True
    for record_index, row in enumerate(source):
        if scanned >= scan_cap:
            exhausted = False
            break
        scanned += 1
        if wanted:
            values = file_row_categories(row, collection)
            if not values or wanted.isdisjoint(values):
                continue
        if row_filter is not None:
            verdict = row_filter(row) if isinstance(row, Mapping) else False
            undecided += verdict is None
            if not verdict:
                continue
        if matched >= offset and (limit <= 0 or len(page_rows) < limit):
            page_rows.append({**row, "record_index": record_index})
        matched += 1
    return _files_category_page(
        payload,
        collection,
        wanted,
        page_rows,
        matched=matched,
        scanned=scanned,
        exhausted=exhausted,
        record_count=len(source),
        offset=offset,
        limit=limit,
        undecided=undecided,
    )


def files_category_positions(index: JsonRowIndex, collection: str) -> dict[str, array]:
    """Ascending row positions per category (:func:`file_row_categories`) of ``collection`` of an
    indexed files output: one pass over its rows per file revision, kept with the row index."""

    def build() -> dict[str, array]:
        positions: dict[str, array] = {}
        for position, row in enumerate(LazyRows(index, collection)):
            for value in dict.fromkeys(file_row_categories(row, collection)):
                positions.setdefault(value, array("q")).append(position)
        return positions

    return index.derived(("files-categories", collection), build)


def filter_indexed_files_by_category(
    payload: Mapping[str, object],
    categories: Collection[str],
    *,
    index: JsonRowIndex,
    offset: int,
    limit: int,
    collection: str = "candidates",
    scan_cap: int = ARTIFACT_PATH_FILTER_SCAN_CAP,
) -> dict[str, object]:
    """:func:`filter_files_by_category` (non-empty ``categories``, ``limit`` > 0, no ``row_filter``) of a
    large files output read through its row ``index``: the matches come from
    :func:`files_category_positions` and only the page's rows are parsed. ``payload`` holds the
    top-level values (the row lists may be placeholders); the page is the same."""
    wanted = frozenset(categories)
    record_count = index.count(collection) or 0
    scanned = min(record_count, scan_cap)
    found = files_category_positions(index, collection)
    lists = [found[value] for value in wanted if value in found]
    matches: Sequence[int] = lists[0] if len(lists) == 1 else sorted(set().union(*lists))
    matched = bisect_left(matches, scanned)
    window = list(matches[offset : min(offset + limit, matched)])
    rows = PrefetchedRows(index, collection, window)
    page_rows: list[object] = [{**rows[position], "record_index": position} for position in window]  # type: ignore[dict-item]
    return _files_category_page(
        payload,
        collection,
        wanted,
        page_rows,
        matched=matched,
        scanned=scanned,
        exhausted=record_count <= scan_cap,
        record_count=record_count,
        offset=offset,
        limit=limit,
    )


def _files_category_page(
    payload: Mapping[str, object],
    collection: str,
    wanted: frozenset[str],
    page_rows: list[object],
    *,
    matched: int,
    scanned: int,
    exhausted: bool,
    record_count: int,
    offset: int,
    limit: int,
    undecided: int = 0,
) -> dict[str, object]:
    """The files page of :func:`filter_files_by_category` around its matched ``page_rows``."""
    total = matched if exhausted else None
    has_more = (offset + len(page_rows) < matched) if limit > 0 else False
    page = files_page_base(payload, collection)
    page[collection] = page_rows
    page["record_count"] = record_count
    page["matched"] = total
    page["pagination"] = {
        "collection": collection,
        "offset": offset,
        "limit": limit,
        "returned": len(page_rows),
        "total": total,
        "matched": total,
        "next_offset": offset + len(page_rows) if has_more else None,
        "previous_offset": max(0, offset - limit) if offset > 0 and limit > 0 else None,
        "has_more": has_more or not exhausted,
        "filtered": True,
        "categories": sorted(wanted) if wanted else None,
        "scanned": scanned,
        "truncated": not exhausted,
        **({"time_undecided_rows": undecided} if undecided else {}),
    }
    return page
