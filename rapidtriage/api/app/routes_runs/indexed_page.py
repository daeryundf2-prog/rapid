"""Unfiltered pages of a large output, read through its row index."""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence

from ....core.jobs import RunJobStore
from ..helpers import get_output_path
from ..json_rows import JsonLayoutError, JsonRowIndex, large_output_index
from ..pagination import paginate_payload

LOGGER = logging.getLogger(__package__)


def _indexed_page(
    store: RunJobStore,
    run_id: str,
    output_name: str,
    collection: str,
    *,
    offset: int,
    limit: int,
    cursor: str | None,
    placeholders: Sequence[str] = (),
    base: Callable[[dict[str, object]], dict[str, object]] | None = None,
) -> tuple[dict[str, object], JsonRowIndex] | None:
    """Unfiltered page of ``collection`` read through the row index of a large output.

    ``None`` when the output is small enough for the parsed-output cache, has no index
    (``json_rows``) or ``limit`` asks for the whole payload: the caller pages the parsed
    payload. The page equals ``paginate_payload`` over the parsed payload (same key order).
    """
    if limit <= 0:
        return None
    try:
        index = large_output_index(get_output_path(store, run_id, output_name))
    except OSError:
        index = None
    total = index.count(collection) if index is not None else None
    if index is None or (total is None and collection in index.keys()):
        return None  # no index, or the collection is not an array: page the parsed payload
    try:
        payload = index.payload_with_placeholders([collection, *placeholders])
        page = paginate_payload(
            base(payload) if base is not None else payload,
            collection,
            offset=offset,
            limit=limit,
            cursor=cursor,
            row_window=(lambda start, count: index.rows(collection, start, start + count)) if total else (lambda _start, _count: []),
            window_total=total or 0,
        )
    except JsonLayoutError:
        LOGGER.info("row index of %s is stale; parsing the whole output", output_name)
        return None
    return page, index
