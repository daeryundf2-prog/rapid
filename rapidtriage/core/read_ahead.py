"""Small evidence reads done a little ahead of the loop that uses them, results in the loop's order.

Opening a file on Windows waits for the virus scanner: 4.8 ms per small file
one after another, 0.6 ms with eight open at once (measured on Windows 11 with
Defender). A loop that reads the head of every file spends most of its time
in that wait.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextvars import copy_context
from itertools import islice
from typing import TypeVar

from .provider_progress import adopt_stage, current_stage
from .unread_evidence import adopt, current_watch

READERS = 8
BATCH_ROWS = 16
"""Rows one task reads: handing a task to a thread costs about as much as a row that needs no read."""
BATCHES_AHEAD = 16

Row = TypeVar("Row")
Read = TypeVar("Read")


def read_ahead(
    rows: Iterable[Row],
    read: Callable[[Row], Read],
    *,
    batch_rows: int | None = None,
    batches_ahead: int | None = None,
) -> Iterator[tuple[Row, Read]]:
    """``(row, read(row))`` for every row in order, read by ``READERS`` threads before their turn.

    ``read`` runs inside the caller's collection scope and cancellable run stage. It should
    return its failures: an exception ends the loop at the first row of its batch. Closing
    the iterator waits for the batches being read. At most ``batch_rows * batches_ahead``
    results (``BATCH_ROWS * BATCHES_AHEAD``) are held before their turn.
    """
    source = iter(rows)
    stage = current_stage()
    watch = current_watch()
    pending: deque[Future[list[tuple[Row, Read]]]] = deque()

    def read_batch(batch: list[Row]) -> list[tuple[Row, Read]]:
        with adopt(watch):
            return [(row, read(row)) for row in batch]

    with ThreadPoolExecutor(READERS, thread_name_prefix="rapidtriage-read-ahead") as pool:

        def submit() -> None:
            if batch := list(islice(source, batch_rows or BATCH_ROWS)):
                pending.append(pool.submit(copy_context().run, adopt_stage, stage, read_batch, batch))

        try:
            for _ in range(batches_ahead or BATCHES_AHEAD):
                submit()
            while pending:
                batch = pending.popleft().result()
                submit()
                yield from batch
        finally:
            for future in pending:
                future.cancel()
