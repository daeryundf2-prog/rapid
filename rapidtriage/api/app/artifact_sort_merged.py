"""One time order over the rows of several artifact kinds (``sort=timestamp`` with two or more ``kind``).

Every kind keeps its own time index (``artifact_sort``: record order, line offsets and UTC ticks, built in the
background). The page order merges those numbers, so only the rows of the asked page are read. Rows without a
readable time follow every timed row, by kind and record.
"""

from __future__ import annotations

import heapq
import threading
from array import array
from collections import OrderedDict
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .artifact_sort import (
    SORT_INDEX_CACHE,
    SortIndex,
    SortState,
    read_rows_at,
    sort_records_path,
    times_for_sort,
)
from .evidence_times import EvidenceFileTimes
from .jsonl_records import payload_profiles

MERGED_SORT_KEY = "timestamp"
MERGED_CACHE_ENTRIES = 4
INLINE_REASON = "인라인 결과는 전체 정렬을 지원하지 않습니다"

_Order = tuple[array, array]
_ORDERS: OrderedDict[tuple[object, ...], _Order] = OrderedDict()
_LOCK = threading.Lock()


@dataclass(frozen=True)
class KindSource:
    kind: str
    payload: Mapping[str, object]
    payload_path: Path


def merged_states(
    run_id: str, sources: Sequence[KindSource], file_times: EvidenceFileTimes | None = None
) -> tuple[SortState, list[SortIndex]]:
    """The combined state of the kinds' time indexes; the indexes only when every one is ready."""
    states = []
    for source in sources:
        records_path = sort_records_path(source.payload, source.payload_path)
        if records_path is None:
            if source.payload.get("artifacts"):
                return SortState("unsupported", 0.0, reason=INLINE_REASON), []
            states.append(SortState("ready", 1.0, index=SortIndex(array("q"), array("q"), array("q"))))
            continue
        states.append(
            SORT_INDEX_CACHE.lookup(
                run_id=run_id,
                kind=source.kind,
                key=MERGED_SORT_KEY,
                records_path=records_path,
                profiles=payload_profiles(source.payload),
                file_times=times_for_sort(file_times, MERGED_SORT_KEY, source.payload),
            )
        )
    refused = next((state for state in states if state.status == "unsupported"), None)
    if refused is not None:
        return SortState("unsupported", 0.0, reason=refused.reason), []
    if any(state.index is None for state in states):
        return SortState("building", sum(state.progress for state in states) / len(states)), []
    return SortState("ready", 1.0), [state.index for state in states if state.index is not None]


def merged_order(
    key: tuple[object, ...], indexes: Sequence[SortIndex], order: str, allowed: Sequence[Collection[int] | None]
) -> _Order:
    """``(kind positions, record indices)`` of the listed rows; ``key`` names the run, the kinds and the filters."""
    key = (*key, order, tuple((index.size, index.mtime_ns) for index in indexes))
    with _LOCK:
        cached = _ORDERS.get(key)
        if cached is not None:
            _ORDERS.move_to_end(key)
            return cached
    positions, records = array("H"), array("q")
    sign = -1 if order == "desc" else 1
    timed = [_timed(position, index, order, sign, allowed[position]) for position, index in enumerate(indexes)]
    for _tick, position, record in heapq.merge(*timed, key=lambda item: (item[0], item[1])):
        positions.append(position)
        records.append(record)
    for position, index in enumerate(indexes):
        keep = allowed[position]
        for record in index.order(order)[len(index.ticks):]:
            if keep is None or record in keep:
                positions.append(position)
                records.append(record)
    with _LOCK:
        _ORDERS[key] = (positions, records)
        while len(_ORDERS) > MERGED_CACHE_ENTRIES:
            _ORDERS.popitem(last=False)
    return positions, records


def _timed(
    position: int, index: SortIndex, order: str, sign: int, keep: Collection[int] | None
) -> Iterator[tuple[int, int, int]]:
    count = len(index.ticks)
    records = index.order(order)
    for at in range(count):
        record = records[at]
        if keep is None or record in keep:
            yield sign * index.ticks[count - 1 - at if order == "desc" else at], position, record


def merged_page(
    sources: Sequence[KindSource], indexes: Sequence[SortIndex], merged: _Order, *, offset: int, limit: int
) -> tuple[dict[str, list[object]], list[list[object]]]:
    """The rows of the window by kind, and their ``[kind, record_index]`` in page order."""
    positions, records = merged
    window = [(positions[at], records[at]) for at in range(offset, min(offset + limit, len(records)))]
    rows: dict[str, list[object]] = {source.kind: [] for source in sources}
    for position, source in enumerate(sources):
        wanted = [record for kind, record in window if kind == position]
        records_path = sort_records_path(source.payload, source.payload_path)
        if wanted and records_path is not None:
            for record, row in read_rows_at(records_path, indexes[position], wanted, payload_profiles(source.payload)):
                rows[source.kind].append({**row, "record_index": record})
    return rows, [[sources[position].kind, record] for position, record in window]
